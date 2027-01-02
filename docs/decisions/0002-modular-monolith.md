# 0002: Modular monolith with a separate worker process

- **Status:** Accepted
- **Date:** 2026-12-20
- **Note of 2027-01-02:** the worker makes no embeddings any more, and no embedding model runs beside the database (#125, decided in [0009](0009-ask-wazuh-directly.md)). The two processes stay

## Context

The platform has seven layers: data sources, connectors, ingestion, storage, retrieval, agent, and app and API. Data sources are outside systems, so six layers are code in this repository. The design must keep clear boundaries between them, so a second use case (IT service management) can reuse the same building blocks.

It is built by one person, about 10 hours a week, on one PC (Ryzen 5 3600, RTX 3060 12 GB, 16 GB RAM). Two kinds of work run at very different speeds:

- **Requests** (search, agent questions) must answer in seconds.
- **Ingestion** (pulling alerts, splitting, embedding on the GPU) runs in batches and can take minutes.

## Options considered

- **A. One application, one process:** every layer is a package in one codebase, and the API process also runs ingestion. Simplest to build and run. A long embedding batch competes with API requests for the CPU, GPU and memory, and a crash in ingestion takes the API down with it.
- **B. Separate services:** each layer is its own deployable service with its own API. Each can be scaled and released alone. For one person this means six services to build, deploy, monitor and version, network calls and their failures between every layer, and contracts that are harder to change while the design is still young. 16 GB of RAM also limits how many containers can run beside PostgreSQL and the embedding model.
- **C. Modular monolith with a separate worker:** one codebase with a package per layer and enforced boundaries, run as two processes from the same code: an API process and a worker process for ingestion and embedding. They share PostgreSQL, which also holds the job queue.

## Decision

Option C.

- One Python package, `knowledge_platform`, with one subpackage per layer: `connectors`, `ingestion`, `storage`, `retrieval`, `agent`, `api`. Shared types live in `core`.
- Layers call each other only through the interfaces defined in Phase 0 (connector, data model, retrieval, agent tool). A layer never imports another layer's internal modules.
- The allowed import directions are checked in CI, so a boundary break fails the build.
- Two entry points: the API (FastAPI) and the worker (ingestion and embedding). Work is handed over through a job table in PostgreSQL. No message broker.

## Why

- It keeps the layer boundaries visible and enforced, which is what the design needs to show, without the cost of running six services.
- Splitting the API from the worker separates the two speeds of work. Embedding batches cannot slow requests down, and each process can be restarted alone.
- A job table in PostgreSQL avoids running a message broker on a 16 GB machine. It is enough for the expected volume of one Wazuh instance.
- Interfaces are cheap to change while they live in one codebase: one pull request changes both sides and the tests.

## Consequences

- One deployable image, run with two commands. Docker Compose runs the API, the worker and PostgreSQL.
- Scaling is per process, not per layer. More workers can be added by running the worker command again; job claiming must therefore be safe when two workers run at once.
- If a layer is later moved out into its own service, its interface already exists; only the transport changes (a function call becomes an HTTP or queue call).
- Revisit when one of these happens: a layer needs to scale or be released on its own; a layer needs another language (for example a high-volume connector); the job table becomes a bottleneck; more than one person works on the code.
