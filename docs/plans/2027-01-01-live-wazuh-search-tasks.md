# Live Wazuh search: tasks

**Goal:** `search_records` and `count_records` on live alerts, with the login of the person who asked.

**Design:** [2027-01-01-live-wazuh-search.md](2027-01-01-live-wazuh-search.md), issue #124.

| Task | Needs | Files it may touch | Result that can be seen |
|---|---|---|---|
| 1. Contract | - | `core/retrieval.py`, `core/__init__.py`, `tests/core/test_retrieval.py` | A result can say how many alerts could not be read |
| 2. Search | 1 | `packs/wazuh/` (new `indexer.py`, `alert_search.py`; `mapping.py`, `__init__.py`), `tests/test_wazuh_indexer.py`, `tests/test_wazuh_alert_search.py` | Every request, answer and failure tested with a pretend server |
| 3. Test indexer | - | `deploy/wazuh/test-indexer/`, `.github/workflows/ci.yml`, `pyproject.toml` (one test marker) | One command starts a temporary Wazuh indexer with security, two groups and their users |
| 4. Real test | 2, 3 | `tests/test_wazuh_live_search.py`, `tests/wazuh_indexer.py` | Same answers as the sample files, and nothing from another group |
| 5. Lab setup and guide | - | `docs/setup/live-search.md`, `docs/setup/wazuh.md`, `deploy/wazuh/config/`, `deploy/wazuh/add-limited-user.sh` and its test | A person can add group labels and a limited user by following the guide |
| 6. Documents | 2 | `docs/architecture.md`, `docs/interfaces.md`, `CHANGELOG.md` | They describe the live search |
| 7. Live lab | 4, 5, the owner's yes | None | The limited-user test on real machines |

## Rules for every task

- Python 3.14, no new library. HTTP through `httpx2`, in the style of `embedding/client.py`: errors raised after the `except` block, no source data, password or answer text in a message or log.
- `core` and the engine contain nothing about Wazuh.
- The tool sends one kind of request only: `POST /wazuh-alerts-*/_search`. Never suggestions, term vectors, or a query text from a person or a model.

## Names

```python
# core
class TemporaryRetrievalError(RetrievalError): ...   # trying again later can help
class SearchResults: evidence; has_more; unreadable: int = 0   # strict, at least 0

# packs/wazuh/indexer.py
class WazuhLogin(ReadOnlyModel): name: RequiredText; password: SecretStr
class IndexerSettings(ReadOnlyModel):
    url: str                      # https only, no login, path or query in it
    instance: str                 # goes into every citation
    certificate_authority: Path
    server_name: str | None       # when the certificate names another host than the url
    timeout_seconds: int = 10     # 1 to 60, for the whole request
class Indexer:                    # one person's connection, closed with aclose or async with
    def __init__(self, settings, login, *, transport=None)
    async def search(self, body: Mapping[str, object]) -> SearchAnswer   # hits, total

# packs/wazuh/alert_search.py
class AlertSearch:                # follows Retriever
    def __init__(self, indexer: Indexer)
```

`knowledge_platform.packs.wazuh` offers `AlertSearch`, `Indexer`, `IndexerSettings` and `WazuhLogin`.

## Task 1: contract

- Tests: `unreadable` is 0 when not given; -1 and true are refused; `TemporaryRetrievalError` is a `RetrievalError`.

## Task 2: search

**Request**

- Fixed settings: `ignore_unavailable=false`, `allow_no_indices=false`, `expand_wildcards=open,closed`, `allow_partial_search_results=false`. The body has `track_total_hits: true` and a `timeout` just under the client's.
- A count is a search with `size: 0`, because only a search says that it ran out of time.
- `limit + 1` alerts are asked for, to know whether there are more.
- Order: `timestamp`, then the length of `id` (fixed script, safe for an alert without an id), then `id`. All three turn round for oldest first.
- Time limits are rounded up to whole milliseconds.
- Fields: `rule.id`, `rule.level`, `rule.groups`, `rule.mitre.id`, `rule.mitre.tactic`, `agent.name`, `data.srcip`, `syscheck.path`, `syscheck.changed_attributes`. All conditions go into `bool.filter`.
- `activity`: the rule ids from the mapping's own table. `service_added` is rule 554 with the path pattern `(.*/)?systemd(/.*)?`, and `file_added` is 554 without it. An unknown activity matches nothing.
- `account`: `data.srcuser` for rules 5710 and 5712, else `data.dstuser`. `acting_account`: `data.srcuser`, never for those two rules.
- `source_ip` for IPv6: the short and the long spelling, each in lower and upper case.
- The table, the rule set and the path rule are shared with `mapping.py`, never written twice.

**Answer**

- Read as a stream, at most 16 MB, not compressed, at most `limit + 1` hits. Strict schema that stops at the first error.
- `timed_out` true, or `_shards.failed` above 0, is an error also with status 200.
- Each hit goes through `ALERTS.map`. One that fails, or has no id, adds 1 to `unreadable` and one line in the log with the index and document id only.
- Filters are checked with `check_filters` first. Another source than `wazuh` raises `RetrievalError`. Labels without `soc`, or kinds without `alert`, give an empty answer without a request.
- `search_documents` raises `RetrievalError`: Wazuh has no documents.

**Failures**, each with its own message and test:

| Case | Error |
|---|---|
| 401 | `RetrievalError`: Wazuh refused the login |
| 403 | `RetrievalError`: this login may not read the alerts |
| 404 | `RetrievalError`: Wazuh has no alert index |
| 400 with `index_closed_exception` | `RetrievalError`: an alert index is closed |
| Other 4xx | `RetrievalError` with the status |
| 408, 429, 5xx, timeout, partial answer, no connection | `TemporaryRetrievalError` |
| Certificate that does not check out | `RetrievalError`: the certificate |

**Connection**

- TLS checked against the given authority and name. The name must be in the certificate's list of names, not only in its subject. Python's extra strict check is left out, because Wazuh's certificate tool leaves out an extension that Python 3.14 asks for. Tests with real certificates: such an authority works; another authority and another name are refused.
- `trust_env=False`, no redirects followed.
- The password is not in `repr`, a message, `__context__`, `__cause__` or a log.

## Task 3: test indexer

- `deploy/wazuh/test-indexer/start.sh <new folder>` starts `wazuh/wazuh-indexer:4.14.12` by digest on a free port of 127.0.0.1, with new certificates and passwords, the real 4.14.12 template, and the roles. It waits until ready and writes `connection.json`:
  `{"url", "certificate_authority", "server_name", "container", "users": {"admin": {"name", "password"}, "everything": {...}, "limited": {...}, "nobody": {...}}}`
- `everything` reads all alert indexes. `limited` reads alert indexes where `agent.labels.team` is `team_a`. `nobody` has no right to them. None has a cluster permission.
- `stop.sh <folder>` removes the container, its network and its volume. A start that fails cleans up after itself.
- CI: a job of its own runs `pytest -m wazuh_indexer`. The existing job runs the rest with `-m "not wazuh_indexer"`. Actions pinned like the others.

## Task 4: real test

- `WAZUH_TEST_INDEXER` holds the path of `connection.json`. Without it the tests are skipped, and fail when `CI` is set.
- The sample alerts and the building alerts, compared with the in-memory retriever: records, order, count and `has_more`, for each filterable field, both orders, limits 1 to all, and time ranges.
- Two groups and one alert without a group: `limited` gets the exact number of its own, for a search, each filter, a count and a fetch by id. `everything` is the control.
- Real failures: wrong password, `nobody`, no index, closed index, an unreadable alert, a container that is stopped.

## Task 5: lab setup and guide

- `add-limited-user.sh` asks for the group label and the user name, and creates the role and the user through the security API. The role reads `wazuh-alerts-*` only, by `agent.labels.team`. It asks for passwords without showing them and never reads `.env` itself.
- The guide covers: the label in the `agent.conf` of the group, moving machines to it, a label for the manager itself, the wait of about a minute, old alerts that stay hidden, that the administrator of a machine can fake its label, that a closed index stops every search, keeping `do_not_fail_on_forbidden` off, and passwords from a company directory (not tested).

## Review focus

1. An alert without `id`, or the same id twice: counted, shown or marked unreadable, never a crash.
2. A filter with 100 values and 20 filters: works within the time limit.
3. A quote, star, slash or bracket in a filter value: only text.
4. Two searches at once on one connection: both answers right.
5. The search is cancelled halfway: the connection still works afterwards.
