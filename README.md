# Enterprise AI Knowledge Platform

A reusable platform that connects enterprise data sources to retrieval and AI agents.
Retrieval-augmented generation (RAG) is one capability of the platform, not the whole product.

## Architecture

The platform has seven layers:

1. **Data sources**: the systems that hold the data, such as a SIEM or an ITSM tool.
2. **Connectors**: read data from each source in a common way.
3. **Ingestion**: clean, split and embed the data.
4. **Storage**: PostgreSQL with pgvector for vectors and JSONB for records.
5. **Retrieval**: find the passages and records that answer a question.
6. **Agent**: plan steps, call tools, and propose actions for a person to approve.
7. **App and API**: the interface people and other systems use.

The full design is in [docs/architecture.md](docs/architecture.md).

## First use case: security operations

Wazuh alerts come in, the agent investigates them, and it writes a report that cites its sources.
A second use case (IT service management) will run on the same building blocks.

## Status

Phase 3: ingestion and connector runner. Finished phases are listed in the [changelog](CHANGELOG.md).

## Tech stack

Python 3.14, FastAPI, pytest, uv, Ruff and GitHub Actions (decision records [0001](docs/decisions/0001-language-and-tooling.md) and [0004](docs/decisions/0004-python-3-14.md)). PostgreSQL 18 with pgvector, SQLAlchemy Core and Alembic ([0007](docs/decisions/0007-database-access.md)), run with Docker Compose ([0002](docs/decisions/0002-modular-monolith.md)).

## How to run

Needs [uv](https://docs.astral.sh/uv/). It installs Python 3.14 and the dependencies.

```bash
uv sync --locked                          # install the locked versions
git config core.hooksPath .githooks       # check commit messages before each commit
uv run pytest                             # run the tests
uv run ruff check . && uv run ruff format --check .  # lint and format check
```

The storage tests need a running database. They are skipped when its settings are missing, and fail when the settings are there but the database is not running: see [Set up the database](docs/setup/database.md).

To run the API in a container: see [Build and run the image](docs/setup/image.md).

To read the sources into the database: see [Run the worker](docs/setup/worker.md).

To see it work with the saved alerts and runbooks: see [Load the samples](docs/setup/samples.md).

To turn text into embeddings on an NVIDIA GPU: see [Run the embedding server](docs/setup/embeddings.md).

Commit and pull request rules are in [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## Project tracking

Work is tracked on the [project board](https://github.com/users/nabilyusaidi/projects/1).

## Copyright

Copyright (c) 2026 Nabil Yusaidi. All rights reserved.
The code is shared for viewing only.
