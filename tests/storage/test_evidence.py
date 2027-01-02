import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID, uuid7

import pytest
from app_rights import app_rights
from attached_errors import text_of_error_and_attached
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from knowledge_platform.core import (
    Evidence,
    RawItem,
    Record,
    RecordEvidence,
    SourceRef,
)
from knowledge_platform.storage import (
    EvidenceNotSavedError,
    LoadedEvidence,
    NewEvidence,
    hash_source_item,
    load_evidence,
    save_evidence,
)
from knowledge_platform.storage import evidence as evidence_module

pytestmark = pytest.mark.anyio

SOC = frozenset({"soc"})
READ_AT = datetime(2027, 1, 1, 3, 0, 0, 123456, tzinfo=UTC)
CONTENT = "markcontent"
REF = SourceRef(source="wazuh-alerts", instance="lab", source_id="1767236400.1")
RAW = RawItem(ref=REF, payload={"rule": {"level": 10}, "full_log": CONTENT})


def record(title: str = CONTENT, *, label: str = "soc") -> RecordEvidence:
    return RecordEvidence(
        record=Record(
            ref=REF,
            kind="alert",
            title=title,
            access_label=label,
            occurred_at=READ_AT - timedelta(minutes=5),
            fields={
                "empty": (),
                "large": 1e16,
                "list": ("b", "a"),
                "small": -0.1,
                "text": 'Zoë \\u0000 "quoted" \n \U0001f600',
                "whole": 2**62,
                "yes": True,
            },
        )
    )


OTHER = RecordEvidence(
    record=Record(
        ref=SourceRef(source="tickets", instance="office", source_id="42"),
        kind="ticket",
        title="SSH",
        access_label="soc",
        occurred_at=None,
        fields={"state": "open"},
    )
)
WITHOUT_TIME = RecordEvidence(
    record=Record(ref=REF, kind="asset", title="web-01", access_label="soc", occurred_at=None)
)


def new(evidence: Evidence) -> NewEvidence:
    return NewEvidence(evidence=evidence, source_hash=hash_source_item(RAW), read_at=READ_AT)


async def save(engine: AsyncEngine, *items: Evidence) -> tuple[UUID, ...]:
    async with engine.begin() as connection:
        return await save_evidence(connection, [new(item) for item in items])


async def load(
    engine: AsyncEngine, *evidence_ids: UUID, labels: frozenset[str] = SOC
) -> LoadedEvidence:
    async with engine.connect() as connection:
        return await load_evidence(connection, evidence_ids, labels)


async def run(engine: AsyncEngine, statement: str, **values: object) -> None:
    async with engine.begin() as connection:
        await connection.execute(text(statement), values)


async def insert_copy(engine: AsyncEngine, copy_json: str) -> UUID:
    """Store this exact text with a hash that fits."""
    evidence_id = uuid7()
    await run(
        engine,
        "INSERT INTO saved_evidence (id, copy_json, copy_hash, source_hash, read_at)"
        " VALUES (:id, :copy, sha256(convert_to(:copy, 'UTF8')), sha256(''), now())",
        id=evidence_id,
        copy=copy_json,
    )
    return evidence_id


async def test_evidence_reads_back_unchanged_in_the_order_asked_for(
    app_engine: AsyncEngine,
) -> None:
    items = (record(), OTHER, WITHOUT_TIME)
    first, second, third = await save(app_engine, *items)

    found = await load(app_engine, third, first, second, first)

    assert [saved.evidence for saved in found.evidence] == [WITHOUT_TIME, record(), OTHER]
    # Equality treats 1e16 and 10**16 as the same value.
    assert repr(found.evidence[1].evidence) == repr(record())
    assert [saved.evidence_id for saved in found.evidence] == [third, first, second]
    assert {saved.source_hash for saved in found.evidence} == {hash_source_item(RAW)}
    assert {saved.read_at for saved in found.evidence} == {READ_AT}
    assert (found.damaged, found.unavailable) == ((), ())


async def test_evidence_that_carries_its_source_hash_is_saved_in_the_same_form(
    app_engine: AsyncEngine,
) -> None:
    carried = OTHER.model_copy(update={"source_hash": hash_source_item(RAW)})

    found = await load(app_engine, *await save(app_engine, carried, OTHER))

    first, second = found.evidence
    assert first.evidence == second.evidence == OTHER
    assert first.source_hash == hash_source_item(RAW)


def test_evidence_with_the_source_hash_of_another_item_is_refused() -> None:
    carried = OTHER.model_copy(update={"source_hash": bytes(32)})

    with pytest.raises(ValidationError, match="source_hash"):
        new(carried)


async def test_nothing_to_save_stores_nothing(app_engine: AsyncEngine) -> None:
    assert await save(app_engine) == ()

    async with app_engine.connect() as connection:
        assert await connection.scalar(text("SELECT count(*) FROM saved_evidence")) == 0


async def test_the_copy_hash_is_the_hash_of_the_stored_text(app_engine: AsyncEngine) -> None:
    await save(app_engine, record())

    async with app_engine.connect() as connection:
        row = (
            await connection.execute(text("SELECT copy_json, copy_hash FROM saved_evidence"))
        ).one()
    assert row.copy_hash == sha256(row.copy_json.encode()).digest()


def test_the_source_hash_has_a_fixed_form() -> None:
    # Another form would make every alert look changed.
    item = RawItem(
        ref=REF,
        payload={
            "timestamp": "2026-12-28T10:10:55.018+0000",
            "rule": {"level": 10, "groups": ["sshd", "syslog"], "mail": False},
            "data": {"srcuser": "zoë\x00", "score": 1.0, "empty": None},
        },
    )

    assert hash_source_item(item).hex() == (
        "b86a13036aa30e3d54e0c3ba697f41045cef319f02279da7b0382ac48dc59832"
    )


HALF_PAIR = f"{CONTENT}\ud800"
# Python writes these two halves the same way as the one character they stand for.
TWO_HALVES = f"{CONTENT}\ud83d\ude00"


@pytest.mark.parametrize("odd", [HALF_PAIR, TWO_HALVES, f"{CONTENT}\x00"])
@pytest.mark.parametrize(
    "place",
    [
        lambda odd: {odd: "v"},
        lambda odd: {"data": {odd: "v"}},
        lambda odd: {"data": [{odd: "v"}]},
        lambda odd: {"data": {"x": odd}},
        lambda odd: {"data": [odd]},
    ],
)
def test_every_text_a_source_can_send_has_a_source_hash(
    place: Callable[[str], dict[str, object]], odd: str
) -> None:
    payload = place(odd)
    shown = ""
    found = None
    try:
        found = hash_source_item(RawItem(ref=REF, payload=payload))
    except ValueError as error:
        shown = text_of_error_and_attached(error)

    assert CONTENT not in shown
    assert found == sha256(json.dumps(payload, sort_keys=True).encode()).digest()


def unchecked_record(**changes: object) -> RecordEvidence:
    """A record whose values were not checked. The normal way to make one refuses odd text."""
    values = {name: getattr(WITHOUT_TIME.record, name) for name in Record.model_fields}
    return RecordEvidence.model_construct(record=Record.model_construct(**values | changes))


@pytest.mark.parametrize("odd", [HALF_PAIR, TWO_HALVES, f"{CONTENT}\x00"])
@pytest.mark.parametrize(
    "build",
    [
        lambda odd: unchecked_record(title=odd),
        lambda odd: unchecked_record(kind=odd),
        lambda odd: unchecked_record(ref=REF.model_construct(**dict(REF) | {"source_id": odd})),
        lambda odd: unchecked_record(fields={odd: "v"}),
        lambda odd: unchecked_record(fields={"x": odd}),
        lambda odd: unchecked_record(fields={"x": (odd,)}),
        lambda odd: unchecked_record(access_label=odd),
    ],
)
async def test_a_copy_that_would_not_read_back_is_refused_without_its_content(
    app_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    build: Callable[[str], Evidence],
    odd: str,
) -> None:
    item = NewEvidence.model_construct(
        evidence=build(odd), source_hash=hash_source_item(RAW), read_at=READ_AT
    )
    async with app_engine.begin() as connection:
        error = None
        try:
            await save_evidence(connection, [new(OTHER), item])
        except (EvidenceNotSavedError, ValueError) as caught:
            error = caught
        count = await connection.scalar(text("SELECT count(*) FROM saved_evidence"))

    assert error is None or CONTENT not in text_of_error_and_attached(error)
    assert CONTENT not in caplog.text
    assert isinstance(error, EvidenceNotSavedError)
    assert not error.is_outage
    assert count == 0


@pytest.mark.parametrize(
    "odd", ["\U0001f600", "\ufffe\uffff", "\x01\x7f\x85\u2028", "e\u0301 \u00e9", "\\ud800", '"\\']
)
async def test_odd_but_possible_text_reads_back_unchanged(
    app_engine: AsyncEngine, odd: str
) -> None:
    items = (
        RecordEvidence(
            record=WITHOUT_TIME.record.model_copy(
                update={"title": odd, "fields": {odd: odd, "list": [odd]}}
            )
        ),
        RecordEvidence(record=OTHER.record.model_copy(update={"title": odd})),
    )

    found = await load(app_engine, *await save(app_engine, *items))

    assert [saved.evidence for saved in found.evidence] == list(items)


def test_the_source_hash_changes_with_the_source_item_only() -> None:
    other_order = RawItem(ref=REF, payload={"full_log": CONTENT, "rule": {"level": 10}})
    changed = RawItem(ref=REF, payload={"rule": {"level": 11}, "full_log": CONTENT})

    assert hash_source_item(other_order) == hash_source_item(RAW)
    assert hash_source_item(changed) != hash_source_item(RAW)


@pytest.mark.parametrize(
    "damage",
    [
        "copy_json = replace(copy_json, 'markcontent', 'markcontenT')",
        "copy_json = copy_json || ' '",
        "copy_json = left(copy_json, -1)",
        "copy_json = ''",
        "copy_hash = sha256('other')",
    ],
)
async def test_a_damaged_copy_is_found_and_not_shown(
    app_engine: AsyncEngine,
    owner_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    damage: str,
) -> None:
    broken, whole = await save(app_engine, record(), OTHER)
    # Only the owner can do this. The app account cannot.
    await run(
        owner_engine,
        f"UPDATE saved_evidence SET {damage} WHERE id = :id",  # noqa: S608 - fixed texts
        id=broken,
    )

    found = await load(app_engine, broken, whole)

    assert found.damaged == (broken,)
    assert [saved.evidence_id for saved in found.evidence] == [whole]
    assert str(broken) in caplog.text
    assert CONTENT.lower() not in (caplog.text + repr(found)).lower()


# The title holds a zero character, which the types for evidence refuse.
WITH_ZERO = WITHOUT_TIME.model_dump_json().replace("web-01", f"{CONTENT}\\u0000")


@pytest.mark.parametrize(
    "copy_json", ["{}", f'{{"{CONTENT}": "{CONTENT}"}}', CONTENT, "[" * 9999, WITH_ZERO]
)
async def test_a_copy_that_is_not_evidence_is_damaged(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture, copy_json: str
) -> None:
    evidence_id = await insert_copy(app_engine, copy_json)

    assert (await load(app_engine, evidence_id)).damaged == (evidence_id,)
    assert str(evidence_id) in caplog.text
    assert CONTENT not in caplog.text


STORED_RECORD = (
    '{"record": {"access_label": "soc", "fields": {"level": 10}, "kind": "alert",'
    ' "occurred_at": "2027-01-01T02:55:00.123456Z", "ref": {"instance": "lab",'
    ' "source": "wazuh-alerts", "source_id": "1767236400.1"}, "title": "SSH"}}'
)
STORED_PASSAGE = (
    '{"access_label": "soc", "kind": "runbook", "passage": 2, "ref": {"instance": "repository",'
    ' "source": "runbooks", "source_id": "ssh.md"}, "score": 0.8, "text": "markcontent",'
    ' "title": "SSH"}'
)


async def test_evidence_in_the_first_stored_form_can_still_be_read(
    app_engine: AsyncEngine,
) -> None:
    """Evidence is kept for 12 months. When this fails, a change to its types needs a default."""
    evidence_id = await insert_copy(app_engine, STORED_RECORD)

    found = await load(app_engine, evidence_id)

    assert [saved.evidence_id for saved in found.evidence] == [evidence_id]


async def test_a_stored_passage_is_damaged_and_the_rest_of_the_list_still_loads(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    """Older versions could save a passage of a document. This version has no type for it."""
    first = await insert_copy(app_engine, STORED_RECORD)
    passage = await insert_copy(app_engine, STORED_PASSAGE)
    (last,) = await save(app_engine, OTHER)

    found = await load(app_engine, first, passage, last)

    assert [saved.evidence_id for saved in found.evidence] == [first, last]
    assert (found.damaged, found.unavailable) == ((passage,), ())
    assert f"Saved evidence cannot be read evidence_id={passage}" in caplog.text
    assert CONTENT not in caplog.text + repr(found.damaged)


async def test_a_damaged_copy_is_reported_whatever_the_labels(
    app_engine: AsyncEngine,
) -> None:
    evidence_id = await insert_copy(app_engine, "{}")

    assert (await load(app_engine, evidence_id, labels=frozenset())).damaged == (evidence_id,)


async def test_a_person_without_the_label_gets_the_same_as_for_an_unknown_id(
    app_engine: AsyncEngine,
) -> None:
    hidden, allowed = await save(app_engine, record(label="hr"), record())
    unknown = uuid7()

    found = await load(app_engine, hidden, unknown, allowed)

    assert [saved.evidence_id for saved in found.evidence] == [allowed]
    assert found.unavailable == (hidden, unknown)
    assert (await load(app_engine, allowed, labels=frozenset())).unavailable == (allowed,)


async def test_the_app_account_can_only_add_and_read(
    app_engine: AsyncEngine, owner_engine: AsyncEngine
) -> None:
    async with owner_engine.connect() as connection:
        assert await app_rights(connection, "saved_evidence") == {
            "SELECT",
            "INSERT (id)",
            "INSERT (copy_json)",
            "INSERT (copy_hash)",
            "INSERT (source_hash)",
            "INSERT (read_at)",
        }


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE saved_evidence SET copy_json = 'x'",
        "UPDATE saved_evidence SET copy_hash = sha256('x')",
        "UPDATE saved_evidence SET source_hash = sha256('x')",
        "UPDATE saved_evidence SET read_at = now()",
        "UPDATE saved_evidence SET saved_at = now()",
        "DELETE FROM saved_evidence",
        "TRUNCATE saved_evidence",
        # The time from which the 12 months count belongs to the database.
        "INSERT INTO saved_evidence (id, copy_json, copy_hash, source_hash, read_at, saved_at)"
        " VALUES (gen_random_uuid(), 'x', sha256('x'), sha256('x'), now(), now())",
    ],
)
async def test_the_app_account_cannot_change_or_delete_evidence(
    app_engine: AsyncEngine, statement: str
) -> None:
    (evidence_id,) = await save(app_engine, record())
    before = await load(app_engine, evidence_id)

    with pytest.raises(ProgrammingError, match="permission denied"):
        await run(app_engine, statement)

    assert await load(app_engine, evidence_id) == before
    assert len(before.evidence) == 1


async def test_the_database_sets_when_evidence_was_saved(app_engine: AsyncEngine) -> None:
    async with app_engine.begin() as connection:
        started = await connection.scalar(text("SELECT now()"))
        first = await save_evidence(connection, [new(record()), new(OTHER)])
        second = await save_evidence(connection, [new(OTHER)])

    found = await load(app_engine, *first, *second)

    # One time for all evidence of one transaction, so the clean-up removes it together.
    assert [saved.saved_at for saved in found.evidence] == [started] * 3


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("copy_hash", "'short'"),
        ("source_hash", "'short'"),
        ("read_at", "'infinity'"),
        ("read_at", "'10000-01-01+00'"),
        ("read_at", "'0001-12-31+00 BC'"),
    ],
)
async def test_the_database_refuses_impossible_values(
    app_engine: AsyncEngine, column: str, value: str
) -> None:
    values = {"copy_hash": "sha256('x')", "source_hash": "sha256('x')", "read_at": "now()"}
    values[column] = value

    with pytest.raises(IntegrityError, match="ck_saved_evidence"):
        await run(
            app_engine,
            f"INSERT INTO saved_evidence (id, copy_json, {', '.join(values)})"  # noqa: S608
            f" VALUES (gen_random_uuid(), 'x', {', '.join(values.values())})",
        )


async def test_a_failed_save_does_not_show_the_content(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    repeated = uuid7()
    monkeypatch.setattr(evidence_module, "uuid7", lambda: repeated)

    with caplog.at_level(logging.DEBUG), pytest.raises(EvidenceNotSavedError) as caught:
        await save(app_engine, record(), record())

    assert str(caught.value) == (
        "the evidence could not be saved: IntegrityError (SQLSTATE 23505)"
    )
    assert not caught.value.is_outage
    assert (caught.value.__cause__, caught.value.__context__) == (None, None)
    assert CONTENT not in text_of_error_and_attached(caught.value) + caplog.text
    assert (await load(app_engine, repeated)).unavailable == (repeated,)


async def test_a_lost_connection_during_a_save_is_an_outage(
    app_engine: AsyncEngine, owner_engine: AsyncEngine
) -> None:
    async with app_engine.connect() as connection, owner_engine.connect() as other:
        await connection.execute(
            text("SELECT set_config('idle_in_transaction_session_timeout', '50', false)")
        )
        await other.execute(text("SELECT pg_sleep(0.5)"))
        with pytest.raises(EvidenceNotSavedError) as caught:
            await save_evidence(connection, [new(record())])

    assert caught.value.is_outage
    assert CONTENT not in text_of_error_and_attached(caught.value)


def test_the_evidence_is_not_in_the_text_of_the_object() -> None:
    assert CONTENT not in repr(new(record()))
