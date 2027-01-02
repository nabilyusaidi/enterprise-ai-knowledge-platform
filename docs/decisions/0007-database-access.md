# 0007: PostgreSQL 18 with SQLAlchemy Core, Alembic and one shared index for pack fields

- **Status:** Accepted
- **Date:** 2026-12-29
- **Note of 2027-01-02:** no table holds embeddings any more (#125). The extension, its Python package and the database image stay, because migrations 0001, 0005 and 0007 need them

## Context

PostgreSQL is already chosen for storage and the job table ([0002](0002-modular-monolith.md)). Before the first table is written, five things need deciding: the PostgreSQL version, the version of pgvector (the extension that stores embeddings), the Python library, the migration tool, and how a pack's filterable fields get an index.

The limits:

- Python 3.14 and async code, because the [retrieval contract](../interfaces.md#retrieval) is async.
- One PC with 16 GB of memory, shared with Wazuh and the embedding model.
- A new use case is a new pack. It must not need a change in the engine.
- The expected volume is a few thousand alerts a day, kept for at least 90 days: roughly 500,000 records.

## Options considered

**PostgreSQL version**

- **18.7:** supported until November 2030.
- **19.0:** supported a year longer, but released in November 2026 and still without a fix release.

**pgvector version**

- **1.0.0:** the current version, with ready-made images for PostgreSQL 18. Released three weeks ago.
- **0.8.7:** older and used for longer, also available for PostgreSQL 18.

**Library**

- **SQLAlchemy Core with psycopg 3:** builds a query from parts, which suits a search whose filters change every time, and passes every value as a parameter. One more library to know.
- **psycopg 3 alone:** fewer parts. We would write our own code to put queries together.
- **SQLAlchemy ORM:** maps rows to objects that can be changed. Our shared types are read-only, so we would convert between two sets of classes.
- **asyncpg:** a fast async driver. It has no synchronous mode, so migrations would need a second driver or extra code.

**Migrations**

- **Alembic:** made for SQLAlchemy, and uses the same driver.
- **yoyo-migrations:** plain SQL files, but its last release was in August 2024 and does not list Python 3.14.

**Index for pack fields** (stored as JSONB)

- **One shared index over all fields:** PostgreSQL's GIN index type, which lists every name and value inside the JSON. It covers every field of every pack.
- **One index per filterable field:** the fastest for finding one value, but every new field needs a new index.
- **No index on pack fields:** only the time index helps.

## Measurements

500,000 generated alerts in PostgreSQL 18.7 with 1 GB of memory. The times are the middle of three runs, with the data already in memory. All three options include the index on time.

| Search | Time index only | One shared index | One index per field |
| --- | --- | --- | --- |
| Check 1: one address, 30 days | 147 ms | 1 ms | under 0.1 ms |
| Check 3: count one rule on one machine, 30 days | 83 ms | 7 ms | 22 ms |
| Check 5: sign-in from one address, after a time | 37 ms | 2 ms | under 0.1 ms |
| Check 6: one machine, 60 minutes | 0.1 ms | 0.2 ms | under 0.1 ms |
| Level 12 or higher, all time | 46 ms | 45 ms | 49 ms |
| Size of these indexes | 19 MB | 58 MB | 142 MB |
| Adding 10,000 records (one run) | 0.13 s | 0.15 s | 7.4 s |

The checks are those of the [investigation checklist](../architecture.md#how-an-alert-is-investigated).

SQLAlchemy 2.1.10, psycopg 3.3.11, Alembic 1.20.1 and the pgvector Python package 0.5.1 were run together on Python 3.14.3. These worked: migrations from an empty database and a second run, async queries, storing the same item twice, storing an embedding, and stopping a query at its time limit.

## Decision

- **PostgreSQL 18.7 with pgvector 1.0.0**, from the image `pgvector/pgvector:1.0.0-pg18-trixie`.
- **SQLAlchemy Core 2.1 with psycopg 3**, without the ORM.
- **Alembic** for migrations.
- **Two indexes for records:** one GIN index (`jsonb_path_ops`) over all pack fields, and one on source and time, newest first with empty times last.

## Why

- One shared index keeps packs out of the database design: a new filterable field needs no index and no migration.
- It answers the checklist searches in a few milliseconds. Indexes per field save at most 2 ms on checks 1, 5 and 6, are slower on the count in check 3, and take more than twice the space.
- Core gives safe query building without a second set of classes.
- One driver serves the application and the migrations.

## Consequences

- "Equals", "any of" and "contains" filters on pack fields must use PostgreSQL's "contains this JSON" operator (`@>`), or the shared index is not used.
- "At least" and "at most" filters, and every filter on a pack field of type `datetime`, do not use the shared index. The level search took about 45 ms, which is fast enough. Filters on `datetime` fields were not measured. A count has no limit, so it may read every record in the time range.
- PostgreSQL guesses how common a value is from a random selection of stored values, about 100 per column by default. For check 1, one kept value with the rare address made it look about 25 times too common (1% of the records; the real share is 0.04%). The search then read 125,000 rows. By calculation this happens after 3.9% of analyses; it was measured after 10 of 150.
- Migration 0008 raises the setting for the pack fields to 500 values. The plan for check 1 then changes at 4 kept values with the address, by calculation after about 1 in 18,000 analyses. A setting of 1,000 is safer still, but an analysis reads 300 rows for each value it keeps: with records of about 1.8 KB it took 607 MB, against 305 MB at 500 and 64 MB by default. The container has 1 GB, of which 256 MB is shared buffers.
- PostgreSQL leaves values over 1,024 bytes out of this selection. That is 10 of the 110 sample alerts. With up to 99.9% of the records over the limit, check 1 kept its good plan at this setting. When all of them are over it, PostgreSQL has nothing to go on and assumes 1%, and the setting does not help. Check 1 on records of about 1.2 KB then still used the shared index, but also read the entries of all 30 days in the time index: about 9 ms with the data in memory and 155 ms without, against 3 ms or less.
- PostgreSQL refuses an index on text converted to a time, so a `datetime` pack field could not get a simple index of its own either.
- pgvector 1.0.0 is three weeks old. If it causes trouble, 0.8.7 is available for the same PostgreSQL version.
- psycopg has an LGPL licence. We use it unchanged as a dependency, which that licence allows.
- Look again if the volume grows well beyond 500,000 records, or if a common search on a number or date field becomes slow. An index for that one field can be added then.
