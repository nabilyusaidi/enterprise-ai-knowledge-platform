# Suggested verdict: tasks

**Goal:** For one alert, code runs the checks and suggests a verdict with its proof.

**Design:** [2027-01-01-suggested-verdict.md](2027-01-01-suggested-verdict.md), issue #113.

| Task | Needs | Files it may touch | Result that can be seen |
|---|---|---|---|
| 1. Contract | - | `core/investigation.py`, `core/pack.py`, `core/base.py`, `core/__init__.py`, `packs/wazuh/surroundings.py` | The names below can be imported |
| 2. Engine | 1 | `agent/investigate.py`, `agent/__init__.py`, `tests/agent/`, `tests/core/test_pack.py`, `tests/core/test_investigation.py` | Results, data age and verdicts for a made-up pack, with every failure |
| 3. Facts | 1 | `packs/wazuh/files.py`, `packs/wazuh/mapping.py`, `packs/wazuh/surroundings_file.py`, `samples/wazuh/` (asset lists, `surroundings.toml`, both READMEs), `tests/test_wazuh_surroundings.py`, `tests/test_wazuh_connector.py`, `tests/test_wazuh_mapping.py` | `read_surroundings` gives the facts of both asset lists |
| 4. Checks and rules | 1 | `packs/wazuh/checks.py`, `packs/wazuh/harmful.py`, `packs/wazuh/harmless.py`, `packs/wazuh/scene.py`, `packs/wazuh/alert_text.py`, `packs/wazuh/checklist.py`, `packs/wazuh/__init__.py`, `tests/test_wazuh_checks.py`, `tests/test_wazuh_rules.py` | Each rule, pattern and block has an alert that fits and one that almost does |
| 5. Building cases and real indexer | 2, 3, 4 | `tests/test_wazuh_verdicts.py`, `tests/test_wazuh_live_verdict.py`, `deploy/wazuh/test-alerts/score.py` | 16 cases with verdict and evidence, and one run against a temporary Wazuh |
| 6. Documents | 2, 3, 4 | `docs/architecture.md`, `docs/interfaces.md`, `docs/threat-model.md`, `CHANGELOG.md` | They describe the proof rules |
| 7. Scoring | 1 to 6, the owner's yes | `docs/research/` | The score on the kept-aside alerts, with every miss |

## Rules for every task

- Python 3.14, no new library. `core` and `agent` contain nothing about Wazuh.
- The checks search only with `search_records` and `count_records`.
- No message or log holds the content of an alert. A reason may name accounts, machines and addresses.
- Nobody opens, lists or runs anything that reads the kept-aside alerts before task 7.

## Names

```python
# agent
async def investigate(record, checklist, retriever, access_labels, *, checked_at,
                      data_age: DataAge | None = None, limits: AgeLimits = AgeLimits()) -> Investigation

# packs/wazuh
def read_surroundings(assets_file: Path, surroundings_file: Path) -> Surroundings   # surroundings_file.py
def alert_checklist(surroundings: Surroundings) -> Checklist                        # checklist.py
```
