# Changelog

Each finished phase of the project gets a version, newest first.

## v0.1 (2026-12-26): design and setup

The design, the contracts between the layers, and the project tooling. There is no working connector, storage or search yet.

### Added

- Python 3.14 project with a FastAPI health check.
- Architecture document: seven layers, one engine with a pack per use case, and import rules between packages.
- Decision records for the language and tooling, the modular monolith, the engine and packs, and Python 3.14.
- Shared shapes for records and documents, and a field list that checks a pack's own fields.
- Contracts for connectors, retrieval, tools and actions, and packs, described in `docs/interfaces.md`.
- Audit of an earlier RAG application: what to reuse and what to rewrite.
- Checks on every pull request: lint, tests, import rules and a secret scan of the full history.
- Contributing guide, pull request template and a local commit message check.
