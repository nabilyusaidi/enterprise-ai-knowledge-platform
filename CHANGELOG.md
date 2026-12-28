# Changelog

Each finished phase of the project gets a version, newest first.

## v0.2 (2026-12-29): data sources

A Wazuh lab that produces real security alerts, and saved samples to test the next phases with. There is no working connector, storage or search yet.

### Added

- Wazuh 4.14.12 in Docker, with a setup script and guide. The dashboard can be opened from other devices over Tailscale.
- Two watched test machines, an outsider, and a script that creates alerts for six situations, such as failed logins, a new account and a new service.
- 110 cleaned alerts from the lab, saved in `samples/wazuh`.
- Eight runbooks and a list of machines and accounts to go with the alerts.
- Tests that map every saved alert, runbook and asset to the shared shapes.
- Decision records for the Wazuh version and for using no public security datasets for now.

### Changed

- A record can say that it has no time, for items such as a machine in an asset list.
- The investigation checklist uses the field names of the Wazuh pack, checked against the saved alerts.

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
