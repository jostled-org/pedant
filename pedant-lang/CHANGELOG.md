# Changelog

All notable changes to this project will be documented in this file.

## [0.13.1](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.13.0...pedant-lang-v0.13.1) - 2026-12-29

### Other

- updated the following local packages: pedant-syntax

## [0.13.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.12.0...pedant-lang-v0.13.0) - 2026-12-29

### Added

- *(snippet)* [**breaking**] support navigation and call graphs in 12 languages

### Other

- name Jostled, LLC in copyright notices and ship both licenses

## [0.12.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.11.0...pedant-lang-v0.12.0) - 2026-12-20

### Added

- [**breaking**] check go, python, and bash style and read their runtime code

### Fixed

- *(kotlin)* end text-tier names at any non-identifier character

## [0.11.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.10.0...pedant-lang-v0.11.0) - 2026-12-20

### Added

- [**breaking**] detect capabilities in kotlin and bound deeply nested sources

## [0.10.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.9.0...pedant-lang-v0.10.0) - 2026-12-09

### Fixed

- *(pedant-syntax)* [**breaking**] parse svelte markup the grammar scanner misreads

## [0.9.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.8.2...pedant-lang-v0.9.0) - 2026-12-08

### Added

- [**breaking**] add JS, TS and Svelte style checks and a dynamic_code capability

### Fixed

- *(pedant-syntax)* give a svelte component no language from a shebang
- [**breaking**] confine file opens, judge gates per language, split enrichment

## [0.8.2](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.8.1...pedant-lang-v0.8.2) - 2026-12-05

### Other

- updated the following local packages: pedant-types, pedant-syntax

## [0.8.1](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.8.0...pedant-lang-v0.8.1) - 2026-10-24

### Other

- updated the following local packages: pedant-types, pedant-syntax

## [0.8.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.7.2...pedant-lang-v0.8.0) - 2026-10-24

### Other

- *(deps)* [**breaking**] update workspace dependencies and raise MSRV to 1.98

## [0.7.2](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.7.1...pedant-lang-v0.7.2) - 2026-08-30

### Other

- updated the following local packages: pedant-types, pedant-syntax

## [0.7.1](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.7.0...pedant-lang-v0.7.1) - 2026-08-23

### Added

- *(syntax)* extract Go grammar facts once for every consumer

### Other

- hoist every duplicated language check into one owner

## [0.7.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.6.0...pedant-lang-v0.7.0) - 2026-08-18

### Added

- *(lang)* [**breaking**] attribute non-Rust capability findings to their callables

### Other

- give each attribution rule one owner and one query

## [0.5.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.4.0...pedant-lang-v0.5.0) - 2026-08-02

### Added

- [**breaking**] implement syntax-substrate-and-snippet-tool

### Fixed

- require pedant-syntax 0.2.0 so packaged builds use one pedant-types version

### Other

- *(lang)* split string analysis by concern
- *(lang)* cover retained syntax migration behavior

## [0.4.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.3.2...pedant-lang-v0.4.0) - 2026-07-18

### Fixed

- [**breaking**] honor .pedant.toml max_depth and stop counting closure nesting

## [0.3.2](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.3.1...pedant-lang-v0.3.2) - 2026-07-18

### Fixed

- *(capabilities)* stop reading OIDs, paths, and versions as network endpoints

## [0.3.1](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.3.0...pedant-lang-v0.3.1) - 2026-07-17

### Other

- *(lang)* split lib.rs into classify and analyze modules

## [0.3.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.2.0...pedant-lang-v0.3.0) - 2026-07-15

### Other

- *(deps)* [**breaking**] update workspace dependencies and raise MSRV to 1.96

## [0.2.0](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.1.2...pedant-lang-v0.2.0) - 2026-06-12

### Added

- [**breaking**] record skipped-file analysis errors in attestations

## [0.1.2](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.1.1...pedant-lang-v0.1.2) - 2026-04-25

### Other

- updated the following local packages: pedant-types

## [0.1.1](https://github.com/jostled-org/pedant/compare/pedant-lang-v0.1.0...pedant-lang-v0.1.1) - 2026-04-20

### Other

- updated the following local packages: pedant-types

## [0.1.0] - 2026-04-19

### Added

- Multi-language capability detection for Python, JavaScript/TypeScript, Go, and Bash
- Tree-sitter AST extraction with regex fallback per language
- Manifest analysis for package.json, setup.py, pyproject.toml, Makefile, justfile, and go:generate
- String literal scanning for endpoints, PEM blocks, key material, and credential prefixes
- Shebang-based language detection for extensionless scripts
