# Audit: earlier RAG application

- **Date:** 2026-12-20
- **Code reviewed:** [rag-knowledge-assistant](https://github.com/nabilyusaidi/rag-knowledge-assistant), commit `25c6a12`
- **Scope:** the retrieval-augmented generation parts (PDF reading, splitting, embedding, database, retrieval, prompts, config). The resume screening, analytics, job post and Streamlit page code is out of scope: this platform does not need those features.

## Summary

No file is reused as is. The code has no tests, no schema file, settings tied to Streamlit, and several patterns this project's standards rule out: one database write per row, broad `except Exception` blocks, `print` for errors, clients built inside modules, and a silent switch to a second model when the first fails.

The ideas below are carried over. All code is rewritten.

## Decision for each part

| Part | Old code | Decision | Reason |
| --- | --- | --- | --- |
| PDF text extraction | `pypdf` text per page, then removes every blank line | Adapt | `pypdf` is fine for the later document use case. Keep paragraph breaks (they help splitting) and add size limits. Not needed for Wazuh alerts, which are JSON. |
| Splitting text into chunks | Splits resumes by section headings such as "experience" | Drop | Resume-specific, with no size or overlap limit. Text before the first heading is lost. Generic documents need a size-and-overlap splitter. Wazuh alerts are likely one record each. Keep only the idea of storing the section name as metadata. |
| Embedding | `BAAI/bge-base-en-v1.5`, normalised vectors, one text at a time, model loaded when the module is imported | Adapt | Keep the model family and normalisation as a starting point; the model is chosen in Phase 4. Rewrite as an injected embedder with batching, a configurable device and model name, and the query prefix BGE recommends for search queries (not used before). |
| Database schema and writes | `documents` and `document_sections` tables with JSONB metadata and a vector column; one connection per call; one insert or update per row; no schema file | Adapt | Keep JSONB metadata next to each vector, and parameterised SQL. Rewrite with a schema migration, an HNSW index, a connection pool, bulk inserts in one transaction, and a content hash so the same input is never stored twice. |
| Retrieval | Cosine distance (`<=>`) with `ORDER BY ... LIMIT k`, then a similarity floor of 0.45; one filter (document id); returns raw tuples; calls the language model itself | Adapt | Keep cosine search on normalised vectors and the similarity floor. Rewrite with typed results, settings for `k` and the floor, metadata filters (rule, agent, severity, time range), and keyword search beside vector search, because alerts are full of ids and IP addresses. Retrieval must not call the model: that belongs to the agent layer. |
| Prompt and answer | "Use only the provided sections" rule; ranked context headers with ids; an explicit "nothing found" reply when retrieval is empty | Adapt | Keep all three. Rewrite the prompts for security alerts with required citations, an injected client with a timeout, and protection against instructions hidden in retrieved text. |
| Model fallback | Any error from the main model sends the same request to a second provider, logged only with `print` | Drop | A failure must be reported, not hidden. Sending alert data to a second provider without notice is also a data handling risk. |
| Config and secrets | Database settings read from Streamlit secrets; API keys read at call time, so a missing key fails late; model names and limits hardcoded | Drop | Rewrite as typed settings from the environment that stop the app at startup when a secret is missing. |
| Tests | None | Not applicable | This project is written test first. |

## Lessons carried over

- Let PostgreSQL rank results (`ORDER BY embedding <=> query LIMIT k`) instead of ranking in Python.
- Normalise vectors and use cosine distance; the two must match.
- Skip the model when retrieval finds nothing, and say so plainly.
- Tell the model to answer only from the given context, and give each piece of context an id it can cite.
- Pass every value as a query parameter; never build SQL from input.

## Mistakes not to repeat

- Ingestion and retrieval imported each other, and retrieval called the model. Layers must depend in one direction only (see decision record 0002).
- The document row and its embeddings were committed separately, so a failure in between left a document with no vectors. One unit of work is one transaction.
- Embedding a new document also embedded every other row missing a vector: a hidden side effect.
- The model was downloaded at import time with no pinned revision.
