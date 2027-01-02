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
| `storage` | Database access and migrations |
| `ingestion` | Duplicate checks, writing |
| `retrieval` | Searches and their check of the access labels |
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

The checks run on the pull request and not again after the merge. GitHub merges only a branch that has the latest `main` and passed them.

A pull request that changes only documents gets a short run: the secret scan, the code style checks and the tests that read documents. CI finds those tests by names such as `"docs"`, `"README.md"` or `"*.md"` in their code. Documents are the Markdown files in `docs/` and `.github/`, `README.md` and `CHANGELOG.md`. Runbooks in `samples/` are test data and get the full run.

The check "Build the lab image" builds the [lab machines](../docs/setup/lab-machines.md) and runs the tests marked `lab_image`. It does this only when `deploy/wazuh/lab/`, `tests/test_wazuh_lab.py` or `.github/workflows/ci.yml` changed. It is not required for a merge, because it needs the servers of Docker Hub, Ubuntu and Wazuh. When it fails, look whether one of them was down before you merge. To run these tests yourself, with Docker running: `uv run pytest -m lab_image`.

## Secret scan

CI scans the full history for passwords and keys with [gitleaks](https://github.com/gitleaks/gitleaks), on every pull request into `main`. If it finds something:

- **Real secret:** cancel or replace it at its source first. Removing the line is not enough, because the secret stays in the git history. Then remove the commit from the branch. If it is already on `main`, add its fingerprint to `.gitleaksignore` once the secret no longer works.
- **False alarm:** add the fingerprint from the scan output to `.gitleaksignore` in the root folder, and say in the pull request why it is safe. Comments such as `gitleaks:allow` have no effect.
