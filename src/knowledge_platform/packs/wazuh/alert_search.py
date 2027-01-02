"""Searches, counts and fetches alerts in Wazuh, following the rules in docs/interfaces.md.

Wazuh decides which alerts the person may see. Two things differ from an exact filter on the
mapped alert: an IPv6 address is found only in its shortest and its full spelling, and a text with
a NUL character or half of a surrogate pair is not found by its cleaned form.
"""

import asyncio
import json
import logging
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
from types import MappingProxyType

from pydantic import ValidationError

from knowledge_platform.core import (
    Filter,
    FilterOperator,
    MappingError,
    RawItem,
    RecordEvidence,
    RecordQuery,
    RetrievalError,
    SavedItem,
    SearchResults,
    SourceRef,
    SourceState,
    check_filters,
)
from knowledge_platform.packs.wazuh.indexer import Hit, Indexer
from knowledge_platform.packs.wazuh.mapping import (
    ACCESS_LABEL,
    ACTIVITIES,
    ALERT_FIELDS,
    ALERT_KIND,
    ALERTS,
    ASSETS,
    FILE_ADDED,
    SERVICE_ADDED,
    SERVICE_PATH,
    UNKNOWN_ACCOUNT_RULES,
)

logger = logging.getLogger(__name__)

type Condition = dict[str, object]

_RULE = "rule.id"
_PATHS = MappingProxyType(
    {
        "rule_id": _RULE,
        "rule_level": "rule.level",
        "rule_groups": "rule.groups",
        "mitre_techniques": "rule.mitre.id",
        "mitre_tactics": "rule.mitre.tactic",
        "machine": "agent.name",
        "source_ip": "data.srcip",
        "file_path": "syscheck.path",
        "changed_attributes": "syscheck.changed_attributes",
    }
)
_ID_LENGTH = "doc['id'].size() == 0 ? 0 : doc['id'].value.length()"
_ONE_MILLISECOND = timedelta(milliseconds=1)
# As many alerts as the largest search gives.
MAX_FETCHED_IDS = 100
# An id can be stored more than once. With long log lines, this many alerts fill one answer.
_MOST_COPIES = 2 * MAX_FETCHED_IDS
_HASH_BYTES = sha256().digest_size


@dataclass(frozen=True)
class AlertCopy:
    """One stored alert, with the SHA-256 of it as Wazuh sent it, before mapping."""

    # Not in repr(), because an alert can hold any text.
    evidence: RecordEvidence = field(repr=False)
    source_hash: bytes


@dataclass(frozen=True)
class FetchedAlert:
    """What this person may read under one id now.

    Wazuh does not say if an alert is deleted or restricted: both give no copies.
    """

    ref: SourceRef
    copies: tuple[AlertCopy, ...] = ()
    # Alerts that Wazuh gave under this id, but that we cannot read.
    unreadable: int = 0

    @property
    def cannot_be_read(self) -> bool:
        return not self.copies

    def confirms(self, source_hash: bytes) -> bool:
        """Whether this person may read the alert with this hash.

        Copies alone do not show that, because another alert can have the same id. A value that is
        no hash raises TypeError or ValueError, because False would say that the alert is another.
        """
        if not isinstance(source_hash, bytes):
            raise TypeError(f"a source hash must be {_HASH_BYTES} bytes, as a bytes object")
        if len(source_hash) != _HASH_BYTES:
            raise ValueError(f"a source hash must be {_HASH_BYTES} bytes long")
        return any(copy.source_hash == source_hash for copy in self.copies)


class AlertSearch:
    """The retriever for live alerts. It sees what the login of its indexer connection may see."""

    source = ALERTS.source

    def __init__(self, indexer: Indexer) -> None:
        self._indexer = indexer

    @property
    def sources_by_label(self) -> frozenset[str]:
        """The asset list keeps its saved label for now, as the project owner decided."""
        return frozenset({ASSETS.source})

    async def search_records(self, query: RecordQuery) -> SearchResults[RecordEvidence]:
        if not _can_match(query):
            return SearchResults[RecordEvidence](evidence=(), has_more=False)
        answer = await self._indexer.search(
            # One more than the limit tells whether there are more.
            {"query": _conditions(query), "sort": _order(query), "size": query.limit + 1}
        )
        # In a thread, so that alerts with long texts hold up other work for a shorter time.
        found = await asyncio.to_thread(self._to_evidences, answer.hits[: query.limit])
        evidence = tuple(item for item in found if item is not None)
        return SearchResults[RecordEvidence](
            evidence=evidence,
            has_more=len(answer.hits) > query.limit,
            unreadable=len(found) - len(evidence),
        )

    async def count_records(self, query: RecordQuery) -> int:
        """Count every match, also an alert that cannot be read. `limit` is ignored."""
        if not _can_match(query):
            return 0
        # Not the indexer's own count request, which does not say when it ran out of time.
        return (await self._indexer.search({"query": _conditions(query), "size": 0})).total

    async def fetch_alerts(self, refs: Iterable[SourceRef]) -> tuple[FetchedAlert, ...]:
        """Ask for alerts by their ids, in one request. The answer has each ref once, in order.

        An error means that no alert is confirmed, also when Wazuh left out only some of them.
        """
        # Each one once. A copy, because the caller's list can change during the request.
        wanted = tuple(dict.fromkeys(refs))
        if len(wanted) > MAX_FETCHED_IDS:
            raise RetrievalError(f"at most {MAX_FETCHED_IDS} alerts can be fetched at once")
        if any(ref.source != ALERTS.source for ref in wanted):
            raise RetrievalError("only alerts can be fetched from Wazuh")
        # Another Wazuh can have another alert with the same id, so this one is not asked.
        ids = [ref.source_id for ref in wanted if ref.instance == self._indexer.instance]
        if not ids:
            return tuple(FetchedAlert(ref) for ref in wanted)
        answer = await self._indexer.search({"query": _all(_has("id", ids)), "size": _MOST_COPIES})
        if answer.total != len(answer.hits):
            raise RetrievalError("Wazuh has too many alerts with these ids, so ask for fewer ids")
        # In a thread, so that alerts with long texts hold up other work for a shorter time.
        return await asyncio.to_thread(self._to_fetched, wanted, answer.hits)

    async def check_saved(self, items: Iterable[SavedItem]) -> dict[SavedItem, SourceState]:
        """Say for each saved alert whether this person may still read it, in one request.

        Never `CHANGED`: another hash can also come from another alert with the same id, while the
        saved one is hidden from this person.
        """
        wanted = tuple(items)
        found = {alert.ref: alert for alert in await self.fetch_alerts(i.ref for i in wanted)}
        return {
            item: SourceState.UNCHANGED
            if found[item.ref].confirms(item.source_hash)
            else SourceState.NOT_CONFIRMED
            for item in wanted
        }

    def _to_fetched(
        self, wanted: Iterable[SourceRef], hits: Iterable[Hit]
    ) -> tuple[FetchedAlert, ...]:
        found: dict[str, list[AlertCopy | None]] = {}
        for hit in hits:
            source_id = hit.source.get("id")
            copy = self._to_copy(hit)
            # The indexer also finds a list with the id in it, which is no id.
            if isinstance(source_id, str):
                found.setdefault(source_id, []).append(copy)
        return tuple(
            _fetched(ref, found.get(ref.source_id, ()))
            if ref.instance == self._indexer.instance
            else FetchedAlert(ref)
            for ref in wanted
        )

    def _to_copy(self, hit: Hit) -> AlertCopy | None:
        evidence = self._to_evidence(hit)
        return None if evidence is None else AlertCopy(evidence, evidence.source_hash)

    def _to_evidences(self, hits: Iterable[Hit]) -> list[RecordEvidence | None]:
        return [self._to_evidence(hit) for hit in hits]

    def _to_evidence(self, hit: Hit) -> RecordEvidence | None:
        try:
            ref = SourceRef(
                source=ALERTS.source,
                instance=self._indexer.instance,
                source_id=hit.source.get("id"),
            )
            return RecordEvidence(
                record=ALERTS.map(RawItem(ref=ref, payload=hit.source)),
                source_hash=_source_hash(hit.source),
            )
        except ValidationError, MappingError, RecursionError:
            # Without the error, because an alert can hold any text.
            logger.warning("Alert cannot be read index=%.200r document=%.200r", hit.index, hit.id)
            return None


def _fetched(ref: SourceRef, found: Collection[AlertCopy | None]) -> FetchedAlert:
    copies = tuple(copy for copy in found if copy is not None)
    return FetchedAlert(ref, copies, unreadable=len(found) - len(copies))


def _source_hash(source: Mapping[str, object]) -> bytes:
    """Saved with evidence and compared later, so another way of writing breaks old hashes."""
    return sha256(json.dumps(source, sort_keys=True).encode()).digest()


def _can_match(query: RecordQuery) -> bool:
    """Check the query. False when no alert can have these labels and kinds."""
    check_filters(query.filters, ALERT_FIELDS)
    if query.source != ALERTS.source:
        raise RetrievalError("only alerts can be searched in Wazuh")
    return ACCESS_LABEL in query.access_labels and (not query.kinds or ALERT_KIND in query.kinds)


def _order(query: RecordQuery) -> list[Condition]:
    """By time, then by id as a number: a shorter id is the lower one."""
    order = "asc" if query.oldest_first else "desc"
    script = {"lang": "painless", "source": _ID_LENGTH}
    return [
        {"timestamp": {"order": order}},
        {"_script": {"type": "number", "order": order, "script": script}},
        {"id": {"order": order}},
    ]


def _conditions(query: RecordQuery) -> Condition:
    limits = {
        name: _rounded_up(limit)
        for name, limit in (("gte", query.occurred_from), ("lt", query.occurred_before))
        if limit is not None
    }
    conditions = [_matches(item) for item in query.filters]
    if limits:
        conditions.append(
            {"range": {"timestamp": {**limits, "format": "strict_date_optional_time"}}}
        )
    return {"bool": {"filter": conditions}}


def _rounded_up(moment: datetime) -> str:
    """The indexer cuts a limit down to whole milliseconds, which would let in earlier alerts."""
    rest = timedelta(microseconds=moment.microsecond % 1000)
    # The last millisecond there is cannot be rounded up.
    if rest and moment - rest <= datetime.max.replace(tzinfo=moment.tzinfo) - _ONE_MILLISECOND:
        moment += _ONE_MILLISECOND - rest
    return moment.isoformat(timespec="milliseconds")


def _matches(item: Filter) -> Condition:
    if item.operator is FilterOperator.AT_LEAST:
        return {"range": {_PATHS[item.field]: {"gte": item.value}}}
    if item.operator is FilterOperator.AT_MOST:
        return {"range": {_PATHS[item.field]: {"lte": item.value}}}
    values = item.value if isinstance(item.value, tuple) else (item.value,)
    # In the order given, each one once.
    values = tuple(dict.fromkeys(values))
    match item.field:
        case "activity":
            return _has_activity(values)
        case "account":
            return _any(
                _all(_is_unknown_account_rule(), _has("data.srcuser", values)),
                _but_not(_has("data.dstuser", values), _is_unknown_account_rule()),
            )
        case "acting_account":
            return _but_not(_has("data.srcuser", values), _is_unknown_account_rule())
        case "source_ip":
            return _has(_PATHS[item.field], _spellings(values))
        case _:
            return _has(_PATHS[item.field], values)


def _has_activity(names: tuple[str, ...]) -> Condition:
    """The same rules as in the mapping, asked the other way round."""
    # A new service is a new file in a certain folder, so these two need the path.
    in_service_folder = {"regexp": {"syscheck.path": {"value": SERVICE_PATH}}}
    file_added = _has(_RULE, _rules_for({FILE_ADDED}))
    choices = []
    if rules := _rules_for(set(names) - {FILE_ADDED, SERVICE_ADDED}):
        choices.append(_has(_RULE, rules))
    if SERVICE_ADDED in names:
        choices.append(_all(file_added, in_service_folder))
    if FILE_ADDED in names:
        choices.append(_but_not(file_added, in_service_folder))
    if not choices:
        return {"match_none": {}}
    return choices[0] if len(choices) == 1 else _any(*choices)


def _rules_for(activities: set[str]) -> list[str]:
    return [rule for rule, activity in ACTIVITIES.items() if activity in activities]


def _is_unknown_account_rule() -> Condition:
    return _has(_RULE, sorted(UNKNOWN_ACCOUNT_RULES))


def _spellings(addresses: Iterable[str]) -> list[str]:
    """Wazuh keeps an address as the machine wrote it."""
    return list(
        dict.fromkeys(
            spelling
            for address in addresses
            for text in (address, ip_address(address).exploded)
            for spelling in (text, text.upper())
        )
    )


def _has(path: str, values: Iterable[object]) -> Condition:
    return {"terms": {path: list(values)}}


def _all(*conditions: Mapping[str, object]) -> Condition:
    return {"bool": {"filter": list(conditions)}}


def _any(*conditions: Mapping[str, object]) -> Condition:
    return {"bool": {"should": list(conditions), "minimum_should_match": 1}}


def _but_not(condition: Mapping[str, object], excluded: Mapping[str, object]) -> Condition:
    return {"bool": {"filter": [condition], "must_not": [excluded]}}
