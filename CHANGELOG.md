# Changelog

Each finished phase of the project gets a version, newest first.

## v0.4 (2026-12-30): ingestion and connector runner

A worker that reads every source on a schedule and stores alerts, assets and runbooks, with runbooks split into chunks and embedded. It reads saved Wazuh files, not a live Wazuh server yet, and there is still no search over document text.

### Added

- The first part of the Wazuh pack: a file connector and mappings for the saved alerts, runbooks and asset list. After the first read it returns only what is new, changed or removed.
- A worker process that checks each source every 60 seconds by default. It carries on by itself after a source was down, and a command reads one source again from the start.
- Documents split at their headings into chunks of at most 1,500 characters.
- A local embedding model, `Qwen3-Embedding-0.6B`, in its own optional server that needs an NVIDIA GPU. The decision record has the measurements.
- Embeddings for every document chunk. An unchanged document is not embedded again.
- Scripts and a guide to back up and restore the database.
- Clean-up of old jobs: finished ones after 7 days and failed ones after 30, by default.
- A test of the whole flow with all saved samples. A second run changes nothing, and a run stopped halfway can be finished later.
- The worker in the Docker image, with a guide to load the samples. Storing runbooks this way with the real embedding server is not tested yet.

### Changed

- A connector's position is saved only if it is still the one the page was read from.
- The worker needs the embedding server to store documents. While that server is down, a page with new or changed documents waits as a whole, including its removals and new access labels.
- A document with more than 500 chunks is refused, and its older version is deleted.
- An install with documents from before embeddings needs a backup, a migration and a reread of its documents. The steps are in the [worker guide](docs/setup/worker.md#upgrade-from-a-version-without-embeddings).

### Fixed

- Searches for a rare value, such as one address, could be slow after an unlucky analysis of the table. PostgreSQL now keeps more sample values, which makes this far less likely.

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
