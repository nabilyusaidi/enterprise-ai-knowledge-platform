# Decision records

Each important design or technology choice gets a short record here: what was chosen, which options were considered, and why.

## How to add one

1. Copy [template.md](template.md) to a new file named `NNNN-short-title.md`, using the next number.
2. Fill in each section. Keep it short.
3. Add it to the list below in the same pull request.

A record is not edited after it is accepted. To change a decision, write a new record and set the old one's status to "Replaced by NNNN".

## Records

| Number | Decision | Status |
| --- | --- | --- |
| [0001](0001-language-and-tooling.md) | Language and tooling | Accepted; Python version replaced by 0004 |
| [0002](0002-modular-monolith.md) | Modular monolith with a separate worker process | Accepted; the worker's reading and embedding replaced by 0009 |
| [0003](0003-engine-and-packs.md) | One engine with use-case packs, and a person approves AI work | Accepted; testing on stored alerts replaced by 0009 |
| [0004](0004-python-3-14.md) | Python 3.14 | Accepted |
| [0005](0005-wazuh-4-14.md) | Wazuh 4.14.12 | Accepted |
| [0006](0006-public-datasets.md) | No public security datasets for now | Accepted |
| [0007](0007-database-access.md) | PostgreSQL 18 with SQLAlchemy Core, Alembic and one shared index for pack fields | Accepted; indexes for alerts and embeddings replaced by 0009 |
| [0008](0008-embedding-model.md) | Qwen3-Embedding-0.6B on Text Embeddings Inference | Replaced by 0009 |
| [0009](0009-ask-wazuh-directly.md) | Ask Wazuh directly, and show the tool's verdict last | Accepted |
| [0010](0010-sessions-in-memory.md) | Keep the sessions of signed-in people in the memory of the server | Accepted |
| [0011](0011-outside-lists.md) | Do not check addresses and files against outside lists for now | Accepted |
