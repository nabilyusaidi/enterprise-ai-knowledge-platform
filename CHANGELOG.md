# Changelog

Each finished phase of the project gets a version, newest first.

## v0.3 (2026-12-29): storage

A PostgreSQL database that keeps records, documents, jobs and proposed actions, and answers exact searches. Nothing fills it from a live source yet, and there is no search over document text.

### Added

- PostgreSQL 18 with pgvector in Docker, with a setup script and guide. Migrations build the tables, and the app uses an account that cannot change them.
- Storage for records, documents and document chunks. Storing the same item again writes nothing.
- Exact search and count over records, with filters, a time range and access labels. The searches of the investigation checklist use an index on 500,000 generated records.
- Saved connector positions, so a restarted connector carries on where it stopped.
- A job table for the worker: one worker per job, up to three tries one minute apart, unless the source asks for another wait.
- Proposed actions with a log that the app cannot change, and an approval queue. When two people decide at once, only one decision counts.
- A Docker image, built, started and checked on every pull request.
- Decision record for the database library, the migrations and the indexes.

### Changed

- A search has a maximum size, such as 20 filters and 100 values in one list.
- The name of a source or instance has at most 63 characters, and the id of an item at most 512.
- Numbers that JSON does not have (NaN and infinity) are refused when a source is read.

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
