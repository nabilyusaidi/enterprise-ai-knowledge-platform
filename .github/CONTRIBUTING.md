# Contributing

Each ticket gets its own branch and pull request. The checks must pass before it is merged.

## Titles

Commits and pull requests use the same title shape:

```
type(scope): subject
```

For example `feat(retrieval): add keyword search`. The whole line is at most 72 characters.

| Type | Use it for |
| --- | --- |
| `feat` | New behaviour |
| `fix` | A bug fix |
| `refactor` | A code change that keeps the behaviour the same |
| `docs` | Documents only |
| `test` | Tests only |
| `chore` | Upkeep, such as version updates |
| `perf` | A speed or memory improvement |
| `ci` | The automatic checks on GitHub |

| Scope | Covers |
| --- | --- |
| `core` | Shared types and contracts |
| `connectors` | The connector runner |
| `embedding` | The shared embedder |
| `storage` | Database access and migrations |
| `ingestion` | Duplicate checks, splitting, embedding, writing |
| `retrieval` | Searches, merging, permissions |
| `agent` | Model calls, tool loop, checklists, approvals |
| `packs` | Use-case packs |
| `api` | The FastAPI application |
| `worker` | The worker process |
| `decisions` | Decision records in `docs/decisions/` |
| `design` | `docs/architecture.md` and `docs/interfaces.md` |
| `deps` | Dependencies |
| `repo` | Everything else: CI, README, settings |

When a change touches several scopes, use the one it is mainly about.

## Commit hook

A local hook rejects commits that do not follow this shape. Turn it on once in each clone:

```bash
git config core.hooksPath .githooks
```

Commit messages that git writes itself, for merges and reverts, are allowed. The hook does not check pull request titles.

## Pull requests

GitHub fills in the [template](pull_request_template.md) when you open a pull request. Complete every section and go through the self-review list before you merge.
