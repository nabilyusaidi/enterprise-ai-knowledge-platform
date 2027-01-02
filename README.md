# Enterprise AI Knowledge Platform

A reusable platform that connects enterprise data sources to retrieval and AI agents.
Retrieval-augmented generation (RAG) is one capability of the platform, not the whole product.

## Architecture

The design has seven layers. Not all of them are built, and some parts will be removed. See [Status](#status).

1. **Data sources**: the systems that hold the data, such as a SIEM or an ITSM tool.
2. **Connectors**: read data from each source in a common way.
3. **Ingestion**: skip duplicates and write the records.
4. **Storage**: PostgreSQL, with JSONB for the fields of each source.
5. **Retrieval**: find the records that answer a question.
6. **Agent**: plan steps, call tools, and propose actions for a person to approve.
7. **App and API**: the interface people and other systems use.

The full design is in [docs/architecture.md](docs/architecture.md).

## First use case: security operations

The goal: a person picks a Wazuh alert, and the agent investigates it and writes a report that cites its sources.
A second use case (IT service management) is planned on the same building blocks.

## Status

Phase 5: AI agent. Earlier versions are described in the [changelog](CHANGELOG.md).

**Works now**

- A worker reads the saved Wazuh alerts and the asset list, and stores them in the database.
- Code can search the stored alerts by exact filters, or ask Wazuh directly with the login of the person who asks.
- A person can sign in to the API with their Wazuh name and password, and sign out.
- Code can run a checklist on one alert and suggest a verdict by fixed rules: real, noise, or needs a person. No language model is used. The result ends with the runbooks for the rule of the alert, when their folder is given.

**Not built yet**

- A screen, and API routes for alerts. The API has only the health check, the sign-in and the sign-out, so the searches and the checklist run from code and tests only.
- Written reports, and the explanation in them. Code writes its sentences and a language model chooses the most important ones. That part is built, but it was tried only with a stand-in server.
- Earlier investigations in the checklist. It does not use them yet.

Search over document text was dropped in decision record [0009](docs/decisions/0009-ask-wazuh-directly.md). Its code, its tables and the embedding server are gone. What an older install has to do is in the [upgrade note](docs/setup/worker.md#from-a-version-that-read-runbooks). The same record plans to remove the stored copy of the alerts.

## Tech stack

Python 3.14, FastAPI, pytest, uv, Ruff and GitHub Actions (decision records [0001](docs/decisions/0001-language-and-tooling.md) and [0004](docs/decisions/0004-python-3-14.md)). PostgreSQL 18 (with pgvector, which only older migrations use), SQLAlchemy Core and Alembic ([0007](docs/decisions/0007-database-access.md)), run with Docker Compose ([0002](docs/decisions/0002-modular-monolith.md)).

## How to run

Needs [uv](https://docs.astral.sh/uv/). It installs Python 3.14 and the dependencies.

```bash
uv sync --locked                          # install the locked versions
git config core.hooksPath .githooks       # check commit messages before each commit
uv run pytest                             # run the tests
uv run ruff check . && uv run ruff format --check .  # lint and format check
```

The storage tests need a running database. They are skipped when its settings are missing, and fail when the settings are there but the database is not running: see [Set up the database](docs/setup/database.md).

The tests that search a real Wazuh indexer are skipped too, unless you start one and tell the tests where it is: see [Test against a temporary Wazuh indexer](docs/setup/test-indexer.md).

Commit and pull request rules are in [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## Setup guides

The platform:

- [Set up the database](docs/setup/database.md)
- [Build and run the image](docs/setup/image.md), which starts the API in a container
- [Run the worker](docs/setup/worker.md), which reads the sources into the database
- [Load the samples](docs/setup/samples.md), to see it work with the saved alerts and asset list
- [Run the language model](docs/setup/model.md), which needs an NVIDIA GPU. No report uses it yet
- [Back up and restore the database](docs/setup/backups.md)

The Wazuh lab:

- [Run Wazuh in the lab](docs/setup/wazuh.md)
- [Create alerts with the lab machines](docs/setup/lab-machines.md)
- [Let a person see only the alerts of their team](docs/setup/live-search.md)
- [Keep alerts with odd values](docs/setup/keep-odd-alerts.md)
- [Test against a temporary Wazuh indexer](docs/setup/test-indexer.md)

## Project tracking

Work is tracked on the [project board](https://github.com/users/nabilyusaidi/projects/1).

## Copyright

Copyright (c) 2026 Nabil Yusaidi. All rights reserved.
The code is shared for viewing only.
