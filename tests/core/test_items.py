import copy
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal

import pytest
from pydantic import ValidationError

from knowledge_platform.core import Document, Record, SourceRef

REF = SourceRef(source="wazuh", instance="lab", source_id="1766543210.12345")
OCCURRED_AT = datetime(2026, 12, 24, 3, 0, tzinfo=UTC)


def make_record(**changes: object) -> Record:
    values: dict[str, object] = {
        "ref": REF,
        "kind": "alert",
        "title": "sshd: authentication failed",
        "occurred_at": OCCURRED_AT,
        "access_label": "soc",
        "fields": {"source_ip": "203.0.113.7", "rule_level": 5, "rule_groups": ["sshd", "auth"]},
    }
    return Record.model_validate(values | changes)


def make_document(**changes: object) -> Document:
    values: dict[str, object] = {
        "ref": SourceRef(source="runbooks", instance="repo", source_id="ssh-brute-force.md"),
        "kind": "runbook",
        "title": "SSH brute force",
        "updated_at": OCCURRED_AT,
        "access_label": "soc",
        "text": "Check whether a login succeeded after the failures.",
    }
    return Document.model_validate(values | changes)


def test_record_keeps_its_source_and_fields() -> None:
    record = make_record()

    assert record.ref == REF
    assert record.fields["rule_level"] == 5
    assert record.fields["rule_groups"] == ("sshd", "auth")


def test_same_id_from_another_instance_is_a_different_item() -> None:
    other = SourceRef(source="wazuh", instance="production", source_id=REF.source_id)

    assert other != REF
    assert len({REF, other}) == 2


@pytest.mark.parametrize("part", ["source", "instance", "source_id"])
@pytest.mark.parametrize("value", ["", "   "])
def test_source_ref_rejects_blank_parts(part: str, value: str) -> None:
    with pytest.raises(ValidationError):
        SourceRef.model_validate(REF.model_dump() | {part: value})


@pytest.mark.parametrize(("part", "limit"), [("source", 63), ("instance", 63), ("source_id", 512)])
def test_source_ref_parts_have_a_length_limit(part: str, limit: int) -> None:
    longest = REF.model_dump() | {part: "é" * limit}

    assert getattr(SourceRef.model_validate(longest), part) == "é" * limit
    with pytest.raises(ValidationError):
        SourceRef.model_validate(longest | {part: "é" * (limit + 1)})


@pytest.mark.parametrize("name", ["ref", "kind", "title", "occurred_at", "access_label"])
def test_record_requires_common_fields(name: str) -> None:
    values = make_record().model_dump()
    del values[name]

    with pytest.raises(ValidationError, match=name):
        Record.model_validate(values)


@pytest.mark.parametrize("name", ["ref", "kind", "title", "updated_at", "access_label", "text"])
def test_document_requires_common_fields(name: str) -> None:
    values = make_document().model_dump()
    del values[name]

    with pytest.raises(ValidationError, match=name):
        Document.model_validate(values)


@pytest.mark.parametrize("make", [make_record, make_document])
@pytest.mark.parametrize("label", ["", " ", "SOC", " soc", "soc\n", "soc\u200b", "\u200b"])
def test_malformed_access_label_is_rejected(make: Callable[..., object], label: str) -> None:
    with pytest.raises(ValidationError, match="access_label"):
        make(access_label=label)


def test_time_without_a_zone_is_rejected() -> None:
    with pytest.raises(ValidationError, match="occurred_at"):
        make_record(occurred_at=datetime(2026, 12, 24, 11, 0))  # noqa: DTZ001


def test_time_is_converted_to_utc() -> None:
    kuala_lumpur = timezone(timedelta(hours=8))

    record = make_record(occurred_at=datetime(2026, 12, 24, 11, 0, tzinfo=kuala_lumpur))

    assert record.occurred_at == OCCURRED_AT
    assert record.occurred_at.tzinfo is UTC


def test_record_may_say_that_it_has_no_time() -> None:
    assert make_record(occurred_at=None).occurred_at is None


def test_document_always_needs_a_time() -> None:
    with pytest.raises(ValidationError, match="updated_at"):
        make_document(updated_at=None)


def test_unknown_key_is_rejected() -> None:
    with pytest.raises(ValidationError, match="severity"):
        make_record(severity="high")


def test_items_cannot_be_changed() -> None:
    record = make_record()

    with pytest.raises(ValidationError):
        record.title = "changed"
    with pytest.raises(TypeError):
        record.fields["rule_level"] = 15  # type: ignore[index]


def test_changing_the_input_does_not_change_the_record() -> None:
    fields = {"rule_level": 5}
    record = make_record(fields=fields)

    fields["rule_level"] = 15

    assert record.fields["rule_level"] == 5


@pytest.mark.parametrize(
    "value",
    [
        float("nan"),
        float("inf"),
        2**63,
        None,
        {"nested": 1},
        [1, 2],
        {"b", "a"},
        b"bytes",
        Decimal("1.5"),
        "a\x00b",
        ["a\x00b"],
        "\ud800",
    ],
)
def test_unsupported_field_values_are_rejected(value: object) -> None:
    with pytest.raises(ValidationError, match="fields"):
        make_record(fields={"value": value})


@pytest.mark.parametrize("character", ["\x00", "\ud800"])
def test_characters_that_cannot_be_stored_are_rejected(character: str) -> None:
    with pytest.raises(ValidationError, match="text"):
        make_document(text=f"before{character}after")


@pytest.mark.parametrize("value", [0, 1766543210, "1766543210", "2026-12-24T03:00:00Z"])
def test_time_must_be_a_datetime(value: object) -> None:
    with pytest.raises(ValidationError, match="occurred_at"):
        make_record(occurred_at=value)


def test_time_that_does_not_fit_in_utc_is_rejected() -> None:
    too_early = datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=8)))

    with pytest.raises(ValidationError, match="occurred_at"):
        make_record(occurred_at=too_early)


def test_changed_copy_keeps_the_original() -> None:
    record = make_record()

    changed = record.model_copy(update={"title": "changed"})

    assert (record.title, changed.title) == ("sshd: authentication failed", "changed")
    assert changed.fields == record.fields


@pytest.mark.parametrize(
    "update", [{"access_label": ""}, {"fields": {"value": None}}, {"severity": "high"}]
)
def test_changed_copy_is_checked_again(update: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make_record().model_copy(update=update)
    with pytest.raises(ValidationError):
        copy.replace(make_record(), **update)


def test_errors_do_not_show_the_value() -> None:
    with pytest.raises(ValidationError) as caught:
        make_record(fields={"password": {"nested": "secret-value"}})

    assert "secret-value" not in str(caught.value)


def test_field_values_keep_their_type() -> None:
    fields = {"flag": True, "count": 1, "score": 1.5, "code": "5712"}

    record = make_record(fields=fields)

    assert {name: type(value) for name, value in record.fields.items()} == {
        "flag": bool,
        "count": int,
        "score": float,
        "code": str,
    }


@pytest.mark.parametrize("item", [make_record(), make_document(metadata={"tags": ["ssh"]})])
def test_json_round_trip_gives_an_equal_item(item: Record | Document) -> None:
    assert type(item).model_validate_json(item.model_dump_json()) == item
