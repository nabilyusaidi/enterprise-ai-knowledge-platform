# 0001: Language and tooling

- **Status:** Accepted. The Python version is replaced by [0004](0004-python-3-14.md)
- **Date:** 2026-12-19

## Context

The platform needs one language and a set of tools before any code is written. It is built by one person, about 10 hours a week, on a Windows PC with WSL2, a Ryzen 5 3600, an RTX 3060 (12 GB) and 16 GB of RAM. Local embedding models will run on that GPU.

## Options considered

- **Python:** the main language for embedding models, vector search libraries and LLM SDKs. Slower than compiled languages, but the slow parts (model inference, database queries) run outside Python.
- **TypeScript (Node.js):** good for web APIs, but fewer local embedding and evaluation libraries, and GPU model support is weaker.
- **Go:** fast and simple to deploy, but few machine learning libraries.

For the other tools:

- **Web API:** FastAPI, Flask or Django. FastAPI has async support, request validation and generated API docs built in. Flask needs add-ons for the same. Django brings an ORM and admin site the platform does not need.
- **Tests:** pytest or unittest. pytest needs less code per test and has fixtures and plugins.
- **CI:** GitHub Actions or an external service. The code and tracker are already on GitHub.
- **Packages and environments:** uv, Poetry or pip with venv. uv is much faster, keeps a lock file and also installs Python versions.
- **Lint and format:** Ruff, or Flake8 with Black and isort. Ruff is one fast tool that does all three.
- **Python version:** 3.12, 3.13 or 3.14. 3.12 gets security fixes only and its support ends in October 2028. 3.13 has had over a year of fixes, is supported by the main machine learning libraries, and is supported until October 2029. 3.14 is the newest, but GPU and machine learning libraries take months to support a new release.

## Decision

- Python 3.13, installed through uv
- FastAPI for the API
- pytest for tests
- GitHub Actions for CI
- uv for packages, environments and the lock file
- Ruff for linting and formatting

## Why

- Python has the widest support for local embedding models, pgvector clients and the SDKs of the large language model providers.
- FastAPI validates requests at the boundary with typed models, which fits a platform built around defined interfaces.
- All the tools are free, run in WSL2 and in GitHub Actions, and are already installed locally.
- Fewer tools means less to set up and maintain for one person.
- Python 3.13 has the longest support of the versions the machine learning libraries already support.

## Consequences

- Moving to a newer Python later means changing the version in the project file and CI, then running the tests.
- Heavy work (embedding, search) runs in models and the database, not in Python loops. If a part becomes too slow, it can move to a separate service later; that is a separate decision (see the monolith or services record).
- uv and Ruff are newer than pip and Flake8. If either stops being maintained, switching back is a small change to the project file and CI.
