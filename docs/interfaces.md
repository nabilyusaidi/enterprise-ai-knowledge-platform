# Interfaces

The contracts between the parts of the platform. They live in `knowledge_platform.core`, which every other package may import. [architecture.md](architecture.md) explains how the parts fit together.

## Records and documents

Every source is mapped to one or both of two shapes. A **record** has fixed fields and is searched mostly by exact filters. A **document** is free text and is searched by meaning.

| Field | Record | Document | Meaning |
| --- | --- | --- | --- |
| `ref` | yes | yes | Where the item came from: `source`, `instance` and `source_id` |
| `kind` | yes | yes | What it is, for example `alert`, `ticket` or `runbook` |
| `title` | yes | yes | Short text shown to people |
| `access_label` | yes | yes | Who may see it |
| `occurred_at` | yes | | When it happened |
| `updated_at` | | yes | When the source last changed it |
| `fields` | yes | | The pack's own fields |
| `text` | | yes | The full text |
| `metadata` | | yes | The pack's own details about the document |

Rules:

- **All three parts of `ref` are required.** An id is unique only within the instance that issued it. Two Wazuh servers can both issue the same id.
- **`access_label` has no default.** An item without one is rejected, so a forgotten label cannot expose data. A label is lower case letters, digits, `_` and `-`, and starts with a letter, so two labels cannot look the same and differ.
- **Times are `datetime` objects with a time zone**, and are converted to UTC. The mapping parses the source's own time format. A time without a zone is rejected, because guessing the zone would put alerts in the wrong order.
- **Items are read-only.** To change one, use `item.model_copy(update={...})`. It returns a new item and checks it again.
- **Unknown keys are rejected**, which catches spelling mistakes in a mapping.
- **Text may not contain the NUL character or half of a surrogate pair**, because PostgreSQL cannot store them. The mapping removes them before creating the item.
- **Validation messages leave out the value**, because source text can hold passwords. Log the message only, never `errors()`, which still contains the value.

`fields` and `metadata` are flat: a name and a value. A value is text, a whole number (up to 64 bits), a decimal number, true or false, or a list of texts. Dates are written as text. When a source has no value for a field, the mapping leaves the field out.

## Field list

A pack declares its record fields in a `FieldList`. Each `FieldSpec` has a name, a type, a description, and whether people can filter on it. The search form, the filters and the database indexes will be built from this list. `metadata` has no field list and is not checked beyond the rules above.

| Type | Accepts |
| --- | --- |
| `text` | Text |
| `integer` | A whole number |
| `number` | A whole or decimal number |
| `boolean` | True or false |
| `datetime` | ISO 8601 text with seconds and a time zone, for example `2026-12-24T03:00:00Z` |
| `ip` | An IPv4 or IPv6 address as text, in its standard short form, so an exact filter finds every match |
| `text_list` | A list of texts |

- **The pack chooses the names**, in lower snake case, for example `source_ip`. They are not copied from the source. Source systems rename fields between versions, and only the mapping should have to change.
- **`FieldList.check(fields)`** raises `FieldCheckError` when a field is not declared or has the wrong type. The error names every problem at once and leaves out the values. The code that maps a source calls it; creating a `Record` does not.
- **Missing fields are allowed.** Sources often leave fields out: an alert about a changed file has no source IP.

## Example

```python
from datetime import datetime

from knowledge_platform.core import FieldList, FieldSpec, FieldType, Record, SourceRef

field_list = FieldList(
    specs=(
        FieldSpec(
            name="source_ip", type=FieldType.IP, description="Source address", filterable=True
        ),
        FieldSpec(
            name="rule_level", type=FieldType.INTEGER, description="Severity", filterable=True
        ),
    )
)

record = Record(
    ref=SourceRef(source="wazuh", instance="lab", source_id="1766543210.12345"),
    kind="alert",
    title="sshd: authentication failed",
    occurred_at=datetime.fromisoformat("2026-12-24T11:00:00+08:00"),
    access_label="soc",
    fields={"source_ip": "203.0.113.7", "rule_level": 5},
)
field_list.check(record.fields)
```
