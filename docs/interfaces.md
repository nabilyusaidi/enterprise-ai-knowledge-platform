# Interfaces

The contracts between the parts of the platform. They live in `knowledge_platform.core`, which every other package may import. [architecture.md](architecture.md) explains how the parts fit together.

## Records and documents

Every source is mapped to one or both of two shapes. A **record** has fixed fields and is searched mostly by exact filters. A **document** is free text, such as a runbook. It is read from its file and not stored in the database.

| Field | Record | Document | Meaning |
| --- | --- | --- | --- |
| `ref` | yes | yes | Where the item came from: `source`, `instance` and `source_id` |
| `kind` | yes | yes | What it is, for example `alert`, `ticket` or `runbook` |
| `title` | yes | yes | Short text shown to people |
| `access_label` | yes | yes | Who may see it |
| `occurred_at` | yes | | When it happened, or `None` for an item without a time |
| `updated_at` | | yes | When the source last changed it |
| `fields` | yes | | The pack's own fields |
| `text` | | yes | The full text |
| `metadata` | | yes | The pack's own details about the document |

Rules:

- **All three parts of `ref` are required.** An id is unique only within the instance that issued it. Two Wazuh servers can both issue the same id. Within an instance the id must be unique across all kinds, so a source that numbers tickets and articles separately needs a prefix, such as `article:42`. `source` and `instance` have at most 63 characters, and `source_id` at most 512.
- **`access_label` has no default.** An item without one is rejected, so a forgotten label cannot expose data. A label is lower case letters, digits, `_` and `-`, and starts with a letter, so two labels cannot look the same and differ.
- **Times are `datetime` objects with a time zone**, and are converted to UTC. The mapping parses the source's own time format. A time without a zone is rejected, because guessing the zone would put alerts in the wrong order.
- **A record without a time says so.** A machine in an asset list did not happen at a moment, so its mapping sets `occurred_at=None`. There is no default: a mapping that forgets the time is rejected. The time an item was loaded is never used instead, because the item would then look like something recent.
- **A document always has `updated_at`.** A text file does not hold its own date, so the connector puts the date in the payload.
- **Items are read-only.** To change one, use `item.model_copy(update={...})`. It returns a new item and checks it again.
- **Unknown keys are rejected**, which catches spelling mistakes in a mapping.
- **Text may not contain the NUL character or half of a surrogate pair**, because PostgreSQL cannot store them. The mapping removes them before creating the item.
- **Validation messages leave out the value**, because source text can hold passwords. Log the message only, never `errors()`, which still contains the value.

`fields` and `metadata` are flat: a name and a value. A value is text, a whole number (up to 64 bits), a decimal number, true or false, or a list of texts. Dates are written as text. When a source has no value for a field, the mapping leaves the field out.

## Field list

A pack declares its record fields in a `FieldList`. Each `FieldSpec` has a name, a type, a description, and whether people can filter on it. The search form and the filters will be built from this list. `metadata` has no field list and is not checked beyond the rules above.

| Type | Accepts |
| --- | --- |
| `text` | Text |
| `integer` | A whole number |
| `number` | A whole or decimal number |
| `boolean` | True or false |
| `datetime` | ISO 8601 text with seconds and a time zone of less than 16 hours, for example `2026-12-24T03:00:00Z` |
| `ip` | An IPv4 or IPv6 address as text, in its standard short form, so an exact filter finds every match |
| `text_list` | A list of texts |

- **The pack chooses the names**, in lower snake case, for example `source_ip`. They are not copied from the source. Source systems rename fields between versions, and only the mapping should have to change.
- **A source field can have two meanings.** Wazuh puts the account that was tried in `data.srcuser` for some rules, and the person who acted for others. The mapping separates them into two fields, so a filter finds only what it asks for.
- **A field can be worked out by the mapping.** Filters compare whole values, so "a file in a `systemd` folder" cannot be a filter. The mapping reads the path and sets `activity` to `service_added`.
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

## Connectors

A connector talks to one instance of one source. It reads changes, and may also carry out approved actions there. It does not change what an item means: that is the mapping's job.

| Type | What it is |
| --- | --- |
| `Connector` | What every connector provides: `source`, `instance` and `fetch(cursor)` |
| `FetchPage` | One page of changes: `items`, `deleted`, `cursor` and `has_more` |
| `RawItem` | One item as the source sent it: its `ref` and its `payload` |
| `ActionConnector` | A connector that also has `perform(command)` |
| `ActionCommand`, `ActionReceipt` | An approved action to carry out, and the item it created or changed |
| `CheckpointStore` | Remembers where each connector stopped, per source and instance |

Reading:

- **The cursor belongs to the connector.** It is text that only the connector understands, such as a time or a page number. `None` means start from the beginning.
- **Save the cursor only after the page is stored.** After a crash the same page is read again. Items are then seen twice, which the duplicate check handles, and none are lost. `DatabaseCheckpointStore` never commits by itself: store the page and save the cursor on one connection, in one transaction.
- **Saving needs the position the page was read from** (`expected`). When another reader moved it in the meantime, `save` raises `PositionMovedError`, and the page must be rolled back.
- **Deleted items are listed in `deleted`.** A source that cannot report deletions leaves it empty.
- **A page comes from one source instance**, and an item cannot be both changed and deleted in it. The runner checks that it is the connector's own instance, and that the cursor moves when `has_more` is true.
- **A payload is read-only at every level**: lists arrive as tuples. It may still hold characters or numbers that the database refuses, so the mapping cleans them before anything is stored. NaN and infinite numbers are refused straight away, because JSON does not have them.
- **Permissions stay in the payload.** When the source says who may see an item, the connector includes that, and the mapping turns it into an access label.
- **Login details are given to the connector when it is created.** They never appear in a page or an error message.

Acting:

- **Every command has a unique key and names its target** (`source` and `instance`). The connector looks for the key in the source before acting, so a retry never creates the same ticket twice.
- **The receipt says which item was created or changed.** When the action edited an item, `previous` holds the old values, so a person can restore them.
- **A receipt is never refused for its size**, because the action already ran. An id in `ref` that is too long for a `SourceRef` is shortened, and its text then ends with `[shortened, sha256 ...]`. Old values that are too large are left out when the receipt is logged, see [Limits of a saved action](#limits-of-a-saved-action).
- **A value that cannot be stored is left out, and everything else stays.** See [Values that cannot be stored](#values-that-cannot-be-stored).
- **Rule for a connector that acts: give the receipt its `ref` as a dict**, `{"source": ..., "instance": ..., "source_id": ...}`, with the id as the source returned it. Never build a `SourceRef(...)` for it. Only a dict is made to fit: `SourceRef(...)` raises an error for an id that is too long or has a broken character, and the result of an action that already ran is then lost.
- **Not every connector can act.** `isinstance(connector, ActionConnector)` tells which have a `perform` method. It does not check the method's arguments.

Failures:

- `TemporaryConnectorError`: a timeout, a rate limit or a fault in the source. The worker tries again later, after `retry_after` seconds when the source gave a wait, but never sooner than 5 seconds.
- `ConnectorError`: a retry will not help, for example a rejected login. The worker reports it with its message and leaves that source alone until it restarts.
- Any other error counts as temporary. Only its type and place are logged, because its message can hold source data. A `ConnectorError` is logged with its message, so never put source data in one.
- A failure is never returned as an empty page, because that would look like "nothing new".

Every call to a source has a timeout, set inside the connector.

## Retrieval

Retrieval finds evidence and never writes answers. There are two ways to ask:

| Method | Takes | Gives back |
| --- | --- | --- |
| `search_records` | `RecordQuery`: exact filters and a time range, over one source | Records, newest first, or oldest first with `oldest_first` |
| `count_records` | The same `RecordQuery` | How many match, ignoring the limit |

Records are found by exact filters only. There is no search over documents.

Rules:

- **Every query needs `access_labels`**, the labels the person may see. There is no default, and an empty set is rejected. Items with any other label are never returned or counted. In a live search, Wazuh decides as well: see [Live alerts from Wazuh](#live-alerts-from-wazuh).
- **Every result has a `citation`**: the `ref` of the record. Its `passage` is always empty now. It stays because every stored action has it, and older ones can hold a number.
- **A result of a live search carries `source_hash`**, the hash of the item as its source sent it. Save it with the evidence, so that the copy can be compared later. It is `None` in a search of our own database, which does not know how the source sent the item. It is left out of JSON and of `repr`.
- **`has_more` is true when the limit cut the list short**, so a partial list is never taken for the whole one. The limit is 1 to 100.
- **A search has a maximum size:** 20 filters, 50 kinds, 100 values in one `any_of` and 1,000 characters in a filter text, a kind or a source. A larger one is refused before it reaches the database. In our own database a search also stops at the time limit in the settings, and after about 70 seconds at the latest.
- **A failed search raises `RetrievalError`.** It is a `TemporaryRetrievalError` when trying again later can help, for example after a timeout. Only the live search makes that difference. The message never contains search text or details from the source.
- **`unreadable` is the number of matching items that could not be read**, within the limit. They are not in `evidence`. An empty result means that nothing was found only when `unreadable` is 0. `count_records` includes such items and does not say how many there are. Our own database never has any, because an item is checked before it is stored: a damaged row fails the search.
- **The time range includes `occurred_from` and stops before `occurred_before`**, so two ranges side by side never count an item twice.
- **A record without a time never matches a time range.** In a search without a range it comes last, whether the order is newest or oldest first. PostgreSQL puts empty times first in a newest-first search, so the query has to ask for them last.
- **Records with the same time have a fixed order.** In our own database, the one stored first counts as the oldest, also among records without a time. In a live search, the lower alert id does.
- **`kinds` narrows the search** to any of the kinds listed, for example `alert`. Left empty, it means all kinds.
- **A record must match every filter.** A record without the field does not match.

A record query names one `source`, because field names belong to the pack for that source.

### Filters

A `Filter` has a field, an operator and a value. `check_filters` compares filters with the pack's field list and raises `FieldCheckError`, which names every wrong field at once. The search form uses it to show errors next to the fields, and the retriever uses it again before searching. A filter that is not well formed, such as an unknown operator, is rejected earlier with a `ValidationError`.

| Operator | Works on | Value |
| --- | --- | --- |
| `equals` | Every type except `text_list` | One value |
| `any_of` | `text`, `ip` | A list with at least one value |
| `at_least`, `at_most` | `integer`, `number`, `datetime` | One value |
| `contains` | `text_list` | One text |

- **Filters on `datetime` fields compare moments in time**, not text: `11:00+08:00` equals `03:00Z`.
- **Numbers compare by the value that is written**, so `5` equals `5.0`. A number never equals true or false.
- **Text compares exactly**, with capitals and spaces. No character has a special meaning.
- **A stored value of the wrong type does not match**, the same as a missing field. The check of the field list keeps such values out when a source is mapped.

Two searches follow these rules:

- **Our own database:** `search_records` and `count_records` of `knowledge_platform.storage`. They take the engine, the query and the field list of its source. They stay until #126 removes our copy of the alerts.
- **Live alerts:** `AlertSearch` of `knowledge_platform.packs.wazuh`.

### Live alerts from Wazuh

`AlertSearch` asks the Wazuh indexer, which stores the alerts, with the login of one person. No route uses it yet. The API uses `Indexer` to check a login. The setup is in [live-search.md](setup/live-search.md).

```python
async with Indexer(settings, WazuhLogin(name=name, password=password)) as indexer:
    results = await AlertSearch(indexer).search_records(query)
```

| `IndexerSettings` | Meaning |
| --- | --- |
| `url` | Address of the indexer, `https` only, without a path or a login |
| `instance` | Name of this Wazuh server in every citation |
| `certificate_authority` | File with the authority that signed the indexer's certificate |
| `server_name` | The name in the certificate, when it is not the host of `url` |
| `timeout_seconds` | Limit for one whole request, 1 to 60, 10 by default |

`load_indexer_settings(environment)` reads them from `PACK_WAZUH__INDEXER_URL`, `..._INSTANCE`, `..._CERTIFICATE_AUTHORITY`, `..._SERVER_NAME` and `..._TIMEOUT_SECONDS`. It gives `None` when none of them is set. A missing or wrong one raises `IndexerSettingsError`, which names the variable and not its value.

Who sees what:

- **Wazuh decides which alerts a person sees.** An `Indexer` belongs to one person and is never shared. It keeps the login in memory until it is dropped, and sends it with every request.
- **Every alert has the label `soc`.** It no longer separates people. It only keeps the contract the same for every source: without `soc` in `access_labels`, the answer is empty and Wazuh is not asked.
- **Hidden alerts leave no trace.** The result cannot say that Wazuh left out alerts that this person may not see.

What is sent:

- **One fixed kind of request**, a search over `wazuh-alerts-*`. A count is the same request without alerts, because the indexer's own count does not say when it ran out of time. Fetching by id is the same request too.
- **`check_login()` sends one other request**, `GET /_plugins/_security/authinfo`. It asks who is signed in and holds nothing but the login.
- **Only alerts can be searched.** Another source raises `RetrievalError`.

Differences from an exact search over mapped alerts:

- **Times count in whole milliseconds**, as Wazuh stores them. A limit with a smaller part is rounded up.
- **An IPv6 address is found in its shortest and its full spelling**, in lower or upper case. Wazuh keeps the spelling of the machine, so any other one is missed.
- **A text with a NUL character or half of a surrogate pair is not found** by its cleaned form.

| What went wrong | Error |
| --- | --- |
| Wazuh refused the login (401) | `LoginRefusedError`, a kind of `RetrievalError` |
| The login is right but may not read the alerts (403) | `RetrievalError` |
| There is no alert index, or one of them is closed | `RetrievalError` |
| The certificate is not the expected one, or its authority file cannot be read | `RetrievalError` |
| The answer is unreadable, compressed, larger than 16 MB or made of too many small parts | `RetrievalError` |
| No connection, no answer in time, or only part of the alerts was searched | `TemporaryRetrievalError` |
| Status 408, 429, or 500 and higher | `TemporaryRetrievalError` |
| Any other status | `RetrievalError` |

- **One closed index stops every search**, also one for other days. Leaving it out would give a count that is too low without a word.
- **An alert that cannot be read** is written to the log with its index and document id only.

#### Fetching alerts by their ids

```python
alerts = await AlertSearch(indexer).fetch_alerts(refs)
```

One request asks for up to 100 alerts (`MAX_FETCHED_IDS`) as the person of the login. More is a `RetrievalError`, and nothing is sent. The answer has one `FetchedAlert` for each `ref`, in the order asked, each one once:

| Value | Meaning |
| --- | --- |
| `ref` | The `ref` that was asked for |
| `copies` | The alerts that Wazuh has under this id and this person may read, each with its `evidence` and `source_hash` |
| `unreadable` | Number of alerts with this id that Wazuh gave but that could not be mapped |
| `cannot_be_read` | True when there are no copies |
| `confirms(source_hash)` | True when one of the copies has this hash. A value that is not `bytes` raises `TypeError`, and one that is not 32 bytes long raises `ValueError` |

- **A deleted and a restricted alert look the same:** no copies. Wazuh does not say which one it is.
- **A Wazuh that refuses, does not answer or leaves out alerts raises the errors above.** No alert is confirmed then. More than 200 alerts in one answer is an error too, because the rest would be left out. An id that is stored more than 200 times can therefore never be confirmed.
- **Only `confirms` with the saved hash shows that a saved alert may be read.** Two alerts can have the same id, one of them hidden from this person. Another hash then means either that the alert changed or that it is another alert, and the answer does not tell which.
- **An alert of another `instance` is never confirmed**, because another Wazuh server can use the same id. Another `source` raises `RetrievalError`.
- **`source_hash`** is the SHA-256 of the alert as Wazuh sent it, as 32 raw `bytes` and not as text. It is made from `json.dumps(source, sort_keys=True)` in Python. This form must not change, because saved hashes would no longer fit. A whole number of more than 20 digits is written as text. A role that hides or masks fields in Wazuh changes what is sent, so that person gets another hash.
- **`check_saved` answers for saved alerts**, in the same single request. It follows the contract `SourceChecker`, see [Reading saved evidence](#reading-saved-evidence). It says `unchanged` when `confirms` is true, and otherwise `not_confirmed`. It never says `changed`.
- **Wazuh shows a change after up to 5 seconds**, the refresh time in its index template. Until then a deleted or newly restricted alert can still be read.

## Sessions

`SessionStore` in `knowledge_platform.api.sessions` keeps the login of each signed-in person in memory. The sign-in starts a session, and the check around the app reads it at each request. The reasons are in [0010](decisions/0010-sessions-in-memory.md).

```python
store = SessionStore[WazuhLogin](settings)
session_id = store.start(login)  # after Wazuh accepted the login
login = store.find(session_id)  # at each request
store.end(session_id)  # sign-out, or when Wazuh refuses the login
```

| Setting | Meaning |
| --- | --- |
| `API_SESSION_IDLE_MINUTES` | A session ends after this time without use. 1 to 30, 30 by default |
| `API_SESSION_TOTAL_HOURS` | A session ends after this time in total. 1 to 8, 8 by default |
| `API_SESSION_LIMIT` | Sessions at the same time. 1 to 1,000, 100 by default |

- **The store does not check the login.** Call `start` only after Wazuh has accepted it.
- **A person has at most 3 sessions**, decided by the project owner on 2027-01-02. A fourth `start` with the same name ends the one that started first. The name counts exactly as it is written, because Wazuh can have `anna` and `Anna` as two people. Wazuh refused every other spelling of a name that was tried: another case, spaces, wide letters and an invisible character. So with Wazuh's own users nobody gets more sessions that way. With a company directory, where a name can be written in several ways, one person could hold more than 3.
- **`find` counts as use**, unless it is called with `counts_as_use=False`. It raises `NoSessionError` for a session that has ended and for one that never existed, without saying which.
- **`start` raises `TooManySessionsError` when no place is free.** No other person is signed out.
- **`end` accepts a session that has already ended**, so signing out twice is no error.
- **Ids are `SecretStr`.** A log line shows asterisks. Only the code that writes the cookie reads the value.
- **A timer calls `remove_ended` every 60 seconds.** The other methods also remove ended sessions, but they do not run while nobody uses the API. The timer goes on after an error and ends with the app.
- **One store for the whole API process.** It is safe to use from several threads. A second process does not know its sessions. A route of the main app finds it in `request.app.state.sessions`.

### Signing in and out

| Route | What it does |
| --- | --- |
| `POST /sign-in` with `{"name": "...", "password": "..."}` | Checks the login with Wazuh and starts a session. At most 4,096 bytes |
| `POST /sign-out` | Ends the session and removes the cookie, also when the session has already ended |

Both answer 204 without a body when they worked. The other answers of the sign-in:

| Answer | Meaning |
| --- | --- |
| 401 `Wazuh did not accept this name and password.` | Wazuh refused the login |
| 429 `Too many sign-in attempts. Try again later.` | A limit is reached. `Retry-After` has the seconds to wait |
| 503 `The sign-in is busy. Try again in a moment.` | Other attempts for the same name or from the same address still wait for Wazuh. `Retry-After` is 1 |
| 503 `Wazuh does not answer. Try again in a few minutes.` | No connection, no answer in time, or a fault in Wazuh |
| 502 `The platform could not check the login with Wazuh. Its log says more.` | Trying again does not help: no Wazuh is set up, its certificate is not the expected one, or its answer is not understood |
| 503 `Too many people are signed in. Try again later.` | The login is right, but all places are taken |
| 413 or 422 | The request is too large or [not valid](#invalid-requests) |

- **A page must send both with `fetch`, not with a plain HTML form.** The same counts for [every other change](#what-every-request-must-pass).
- **A login that may not read any alert can sign in**, because its password is right. Its searches then fail with a clear error.
- **Signing in again in the same browser ends the session before.**
- **The password is in no answer, log line, error or database table.** The name is not logged either, because people sometimes type their password there.

**The limits**, decided by the project owner on 2027-01-02:

| Counted for | Limit | Refused for |
| --- | --- | --- |
| A name | 3 wrong passwords within 15 minutes | 15 minutes after the last one |
| An address | 5 wrong passwords within 5 minutes | 5 minutes after the last one |

- **Only a password that Wazuh refused counts.** A Wazuh that is down counts for nobody.
- **An attempt that waits for Wazuh takes a place**, so many attempts at the same time cannot pass a limit. When the attempts that still wait take the last places, one more gets the 503 `The sign-in is busy`. It does not count as an attempt.
- **A right password does not clear the count.** Otherwise a person could sign in with their own name between guesses at other names.
- **Another spelling makes no new name** for the limit: upper or lower case, more spaces, wide letters, or invisible format characters, such as a space without width.
- **An IPv6 address counts together with its network of 64 bits**, because one customer usually has all of it.
- **At most 10,000 names and 10,000 addresses are counted.** When a list is full, a new name or address is refused. Dropping an old one would open a way around the limit.
- **Somebody can block the name of another person** with three wrong passwords, each time for 15 minutes. A session that is already open goes on.
- **A restart clears the counts.**

**The address that counts** is the one that connects:

- **A forwarded address counts only from a proxy named in `API_TRUSTED_PROXIES`**: IP addresses with commas between them. An IPv4 address is also recognised in the form `::ffff:10.0.0.1`. Networks and `*` are refused. The same setting decides who may say that the outside address is `https`. Without it, no forwarded address is trusted.
- **Start uvicorn with `--no-proxy-headers`**, as the image does. Without this option uvicorn trusts `127.0.0.1` and `FORWARDED_ALLOW_IPS` by itself, before the platform sees the request.
- **A request whose own address is in `X-Forwarded-For` is refused with a 400**, because the server may have taken the address from there. Behind a named proxy only the last entry is compared.
- **Behind Docker everybody can have the same address**, see the [guide for the image](setup/image.md#the-address-that-the-limits-count).

### Asking Wazuh in a route

```python
@app.get("/example")
async def example(indexer: Annotated[Indexer, Depends(person_indexer)]) -> ...:
```

- **`person_indexer` in `api/person_wazuh.py` opens the connection** with the login of the session, and closes it after the request. Always use it. `tests/api/test_api_opens_wazuh.py` fails when other code in `api/` opens a connection. Only the sign-in may check a login without it, because it has no session yet.
- **The session ends at the moment that Wazuh refuses the login**, also when the route catches the error, as the checks on an alert do.
- **A route that does not catch `LoginRefusedError`** answers 401 `Wazuh no longer accepts this login. Sign in again.` The cookie stays, because a slow answer to an old request could remove the cookie of a newer sign-in. The old session has ended already, so its cookie opens nothing, and the sign-out removes it.
- **Another session of the same person ends at its own next question to Wazuh.**

### What every request must pass

Two checks in `api/request_checks.py` are around the whole app, so a new route, router or mounted app is behind them without any extra code.

| Check | Answer when it fails |
| --- | --- |
| A request that changes something must come from our own page | 403 |
| The request needs a valid session | 401 `{"detail": "Sign in first."}` |

- **`OPEN_ROUTES` lists the routes that need no session**, as method and exact path: `GET /health`, `POST /sign-in` and `POST /sign-out`. Uvicorn's `--root-path` changes the path, so with that option these are closed too.
- **The 401 is the same for every address**, also one that does not exist, and for a missing, unknown or ended session.
- **A route reads the login from `request.state.login`.**
- **Only a request of our own page, or an address that the person typed or opened from a bookmark, counts as use of the session.** It is known by `Sec-Fetch-Site` (`same-origin` or `none`) or by our own `Origin`. A page on another port of the same machine gets the cookie sent along too, but it cannot keep a session open. Chromium sends `same-site` then, also for a link. A `GET` without any of these headers does not count either.
- **A change is every method except `GET`, `HEAD` and `OPTIONS`.** A route for one of these three must not change anything, because this check does not cover it. A websocket counts as a change. Its session is checked only when it opens. The server has no websocket library yet, so websockets are tested only with the test client.
- **`Origin` must be exactly our own scheme, name and port**, compared with the `Host` header. `null` is refused. When `Sec-Fetch-Site` is there, it must be `same-origin`.
- **When both headers are missing, a change is refused.** Current browsers send at least one of them with a change, so nothing then says where the request comes from. A script that has a session must send `Origin` itself.
- **A page must send changes with `fetch`, not with a plain HTML form.** Our `Referrer-Policy: no-referrer` makes the browser send `Origin: null` with a form. This was seen in Chromium.
- **Behind a proxy that adds HTTPS, the API must know the outside address.** The proxy passes on `Host`, sets `X-Forwarded-Proto` and adds the address of the sender to `X-Forwarded-For`, and `API_TRUSTED_PROXIES` names its address. Without this every change is refused. This was not tried with a real proxy.

### The session cookie

`api/session_cookie.py` holds the name and the settings. The sign-in calls `set_session_cookie(response, session_id)`. The sign-out calls `remove_session_cookie(response)`, with the same settings: a browser ignores a removal without `Secure` for this name. The id is read from this cookie only.

| Setting | Value | Why |
| --- | --- | --- |
| Name | `__Host-session` | The browser refuses it without the three settings below, or with a domain |
| `Secure` | yes | Sent over HTTPS only, or to this machine |
| Path | `/` | One cookie for the whole platform |
| Domain | not set | Other names under the same domain do not get it |
| `HttpOnly` | yes | Scripts in the page cannot read it |
| `SameSite` | `Strict` | The browser does not send it with a request from another site. Another port of the same machine is the same site, so there only the check of `Origin` helps. A person who follows a link from another site arrives without the cookie, also when signed in |
| End date | not set | The store decides when a session ends |

**Reading it:** two cookies with this name, or a name with odd characters around it, count as no cookie.

**Without HTTPS:** the [guide for the image](setup/image.md) opens the platform at `http://127.0.0.1:8000`. Chromium treats `127.0.0.1` and `localhost` as safe and keeps a `Secure` cookie there. This was tried. It did not keep the cookie at another address of the same machine over `http`. Safari is reported to refuse it on `localhost` as well. Firefox and Safari were not tried. Any address other than these two needs HTTPS.

**Other programs at the same host name:** a browser does not separate cookies by port. So a program on another port of the same host name can do two things:

- **It receives the session cookie** when the person opens one of its pages, and can then use the session as that person until it ends. `HttpOnly` does not help, because the server of that program reads the cookie.
- **It can set its own session cookie**, or remove ours. The person could then work in the session of somebody else without noticing it.

Both were tried in Chromium. The platform cannot prevent either. Open it at a host name that no other program on the machine uses. In the lab, open the platform at `127.0.0.1` and the Wazuh dashboard at `localhost`, because a cookie for `localhost` also goes to `localhost:8443`.

### Invalid requests

An invalid request gets a 422 that says which part is wrong and why, without anything that was sent:

```json
{"detail": [{"place": "body", "problem": "missing"}]}
```

- **`place`** is `path`, `query`, `header`, `cookie` or `body`. **`problem`** is the name that pydantic gives the error.
- **The name of the field and the message are left out**, because both can hold what was sent.
- **A body that cannot be read as text gets a 400** with a fixed message.
- **An answer of our own that does not fit its `response_model` gets a 500.** The log names the route and the kind of problem, not the data. Other errors in a route go into the log with their message, so a model that checks private data must hide its input, as `ReadOnlyModel` does.
- **A mounted FastAPI app needs `hide_invalid_input(mounted_app)`**, because it has its own error handlers. A test fails without it.
- **The log of the server has the path of each request and not the query.** So nothing secret may be part of a path.

## Tools and actions

The model can use two things. A **tool** only reads, so it runs straight away. An **action** changes something outside the platform, so a person is always involved.

### Tools

A `Tool` has a name, a description, an input type and a function to run.

- **The input is checked first.** `tool.call(arguments, context)` raises `InputError` before the function sees wrong input. Unknown fields are an error too. The message names only declared fields and leaves out the values, so it is safe to log and to send back to the model.
- **The platform supplies the `ToolContext`**: the access labels of the person and the retriever. The model cannot see or change it.
- **The evidence is checked afterwards.** If a tool returns evidence with a label the person does not have, the call raises `AccessLabelError`.
- **A `ToolResult` has a summary and the evidence behind it**, so the answer can cite its sources. Both are data, never instructions: source text can be written by an attacker. The summary must not quote source text, because it reads as written by the platform.

### Actions

An `ActionSpec` describes an action a pack offers: its name, the source it changes, its input type and how it is approved.

| Approval mode | What happens |
| --- | --- |
| `approve_before` (default) | Nothing runs until a person approves |
| `review_after` | It runs, then a person confirms or corrects it |

`review_after` is allowed only when the pack also states that the action `only_edits_a_record` and is `easy_to_undo`. There is no risk level: a low, medium or high score would be a second, less clear rule for the same question.

`spec.propose(...)` checks the arguments and returns an `ActionCase`: one proposed action, the system it will change, the reason and evidence for it, and a log of every step. Without evidence there is no proposal. The spec names the source to change. The platform supplies the case id and the instance. Neither comes from the model.

| Status | Allowed next steps |
| --- | --- |
| `waiting_for_approval` | Approve or correct (`ready`), reject (`rejected`) |
| `ready` | Start a try (stays `ready`), done (`finished`, or `waiting_for_review` when no person has decided yet), failed (stays `ready` for a retry), reject (`rejected`, which stops it) |
| `waiting_for_review` | Approve (`finished`), correct (`ready`, so it runs again) |
| `finished`, `rejected` | None |

An unexpected result can come in at any status, see below. After an unexpected `done` the case goes to `waiting_for_review`, and only a case in `waiting_for_approval` stays there. An unexpected `failed` never changes the status, because nothing ran.

To run an action:

1. `case.start(at=...)` logs that a try begins. It raises `ActionLimitError` when the case has no room for another try.
2. Save the case and commit. When two tries start at the same time, the second one gets `OutdatedActionCaseError` here, before anything runs.
3. `case.command()` gives the connector its command.
4. Log the result with `case.done(receipt, key=command.key, at=...)` or `case.failed(key=command.key, at=..., comment=...)`, and save the case. When the result does not fit, this raises `UnexpectedResultError`: save the case that comes with that error.
5. When saving in step 4 raises `OutdatedActionCaseError`, another step was stored meanwhile, for example because a person rejected the case. Keep the receipt, load the case again, log the same result on it with the same key and time, and save. The same holds for the case of an `UnexpectedResultError`. Repeat this until the result is saved, or until logging it raises `ActionStateError` because it is already in the log.
6. After a crash or a timeout, when nobody knows whether the action ran, log nothing and go back to step 1. The command has the same key, so the connector finds the item that is there. Log what it answers. `start` can be refused here, because a person rejected the case, because it is full, or because another result came in. A person then looks in the source system whether the action ran. Rejecting a case does not stop a try that is already running.

`failed` is only for an action that surely did not run. After a `ConnectorError`, log it only when the source clearly refused the command before it changed anything, for example because of a rejected login or a field that it does not accept. An unclear failure, such as a timeout, a broken connection or an answer that cannot be read, is no proof that nothing ran. Follow step 6 then.

- **An impossible step raises `ActionStateError`**, for example running a rejected action, a decision earlier than the step before, or a correction that changes nothing.
- **A result is never refused for its time.** A result is `done` or `failed`. One that is earlier than the last step is logged with the time of that step in `at`, so the order stays right, and with its own time in `reported_at`. For every other step `reported_at` is empty. Up to 5 minutes is normal, because the clocks of two machines can differ. Earlier than that it is an unexpected result. So is one with a time that cannot be right: more than 5 minutes ahead of the platform's clock, or no time with a time zone. It gets the time at which it came in, and the time that was sent is in the comment.
- **A result names the command it belongs to**, with the `key` of that command. A late result of the old arguments can therefore never close a case that was corrected since.
- **Every new try sends a new time**, also after a try that failed. Two results of one command with the same time cannot be told apart from one that changed on the way.
- **A result that does not fit raises `UnexpectedResultError`:** it names another command, comes too late, has the time of an earlier try, has no readable id, names a second item, or comes in while the case is not `ready`. The message says what is wrong. The error has a `case`, in which the result is logged as `unexpected`, with its receipt and with a comment that says what came in. **The caller must save that case**, or nobody can see that the action ran. Do not write the error object to a log, because its `case` holds the arguments and the reason.
- **After an unexpected `done`, a person must check it.** They look in the source system first. A correction gives a new command with a new key, so the connector cannot find the item that an earlier command made, and can make a second one. What their decision does depends on the status:
  - In `waiting_for_review`, approving closes the case, and nothing more runs. Correcting it, also with the same arguments, lets the action run again. This is also so when another `done` of the old arguments comes in after a correction that has not run yet: approving then closes the case, and the correction never runs. Correcting again makes it run.
  - In `waiting_for_approval`, nobody has approved the action yet. Approving or correcting it lets the action run, although it may have run already. Rejecting it closes the case.
- **An unexpected `failed` is only shown in the case.** A rejected case stays rejected, and a `ready` one can go on.
- **A result that is already in the log is refused** with `ActionStateError`. It was saved the first time, so nothing is lost. A `done` is the same when the command and the item in the receipt (`ref`) are the same. There are three exceptions. A receipt with other old values that is not marked `already_done` says that the action ran twice, so it is saved as unexpected. When the first one came in as unexpected and the case is `ready` for that command since, it is logged as `done`, so that the case can be finished. When the old values were left out as a whole, they cannot be compared, so the time must be the same too, unless the receipt is marked `already_done`. A `done` without a `ref` is the same when the time and the whole receipt are. A `failed` is the same when the command, the time and the comment are. Texts and old values are compared after they were made smaller, so a large result is recognised too.
- **A proposal, a start or a decision may be at most 5 minutes ahead of the platform's clock.** One further ahead raises `ActionStateError`, because it would block every later step. After a step that is up to 5 minutes ahead, a start and a decision are refused until the platform's clock has passed the time of that step. Every step takes a `clock`, so a test can set the time. Without it they use the clock of the computer the platform runs on. Loading a stored case does not look at the clock.
- **An action that already ran is corrected, not rejected.** The receipt in the log holds the old values, and correcting it back to them undoes it. When `previous_left_out` is set, the old values were not saved, and a person has to find them in the source.
- **The log is the record.** Each entry has the event, the time, the reported time of an early result, the person who decided, and the arguments when they were set or changed. The status is worked out from the log, so the two cannot disagree. A stored case with an impossible history is rejected when it is loaded.
- **What was approved is what runs.** Arguments cannot be changed after approval. Arguments with invisible characters, or values that would change when stored, are rejected with `InputError`. Passwords and other secrets never go in arguments.
- **The case carries the access labels of its evidence.** A person needs all of them to see it.
- **`case.command()` gives the connector its command**, only when the last step is a started try. A retry keeps the same key, so the connector can tell it has already run. A correction gets a new key, because it is a new change.
- **The approval mode is saved with the case.** Changing the pack later does not change actions already proposed.

### Limits of a saved action

Most limits are constants in `core/action_limits.py`. Three others are older and also used elsewhere: the action name in `core/fields.py` (`FieldName`), and the access label (`AccessLabel`) and the item in a receipt (`SourceRef`) in `core/items.py`.

| Part | Limit | Over the limit |
| --- | --- | --- |
| Case id | 200 bytes | Refused |
| Source, instance | 63 bytes each | Refused |
| Action | 63 characters | Refused when the action is defined |
| Reason | 4,000 characters | Refused |
| Citations | 200 | Refused |
| Access labels | 50, each at most 63 characters | Refused. A longer label is refused when the evidence is made |
| Arguments | 100,000 bytes of JSON | Refused |
| Person | 300 bytes | Refused |
| Comment of a decision | 4,000 characters | Refused |
| Comment of `done` or `failed` | 4,000 characters | Shortened |
| Old values in a receipt (`previous`) | 500,000 bytes of JSON, and the room that the case has, see below | Left out |
| Item in a receipt (`ref`) | 63 characters for the source and for the instance, 512 for the id | Shortened |

- **The case id, source, instance and person are counted in bytes**, because the case id is part of a database index, and that has a limit in bytes. An item id in a receipt or citation is in no index of these tables and keeps the limit of `SourceRef`, in characters. JSON is counted as it is stored: a letter outside ASCII, such as é, takes 6 bytes, and an emoji takes 12.
- **A part over its limit raises `InputError`** when an action is proposed or a person decides. It names each part and its limit, and never repeats the text. Nothing is logged.
- **A result is never refused for its size**, because the action already ran or was already tried. A shortened text keeps its start and ends with `[shortened, sha256 ...]`.
- **`previous_left_out` in the receipt shows that the old values were left out.** It holds their size and their SHA-256. `previous` is then `None`, so a person cannot use the receipt to undo the action. Without `previous_left_out`, a `previous` of `None` means that the connector gave no old values. When nothing was left out, the stored receipt does not have the key `previous_left_out`.
- **Old values over 100,000 bytes are kept, but cannot be put back with a correction**, because they are over the limit for arguments. A person restores them in the source.
- **The same text is always shortened in the same way**, so a result is still recognised when it is delivered again, and saving it twice still counts as saved. After a change of the lengths in `SourceRef` or of the length of the hash, a result that was shortened before is no longer recognised. A change of the limit for comments affects only failed results, because a `done` result is recognised by its receipt.
- **A stored case over a limit still loads.** Its results are still saved, and a person can still close it. Only a new try, and a decision that leads to one, is refused.

A whole case has two limits, decided on 2027-01-02:

| Part | Limit | Over the limit |
| --- | --- | --- |
| Steps of a case | 100 | A new try is refused before it runs, with `ActionLimitError` |
| A case in total | 4,000,000 bytes | The same |

- **The room is checked when a try starts**, never when its result comes in. A try starts only when all of this fits too: one result of the largest size, a result without old values for each other try that has not reported yet, the decision after each of them, and a person who rejects the case meanwhile. So a first try needs 4 free steps and about 570,000 free bytes, and each other open try 2 steps and about 54,000 bytes. Starting and failing takes 2 steps, so an approved action can be tried 48 times. About 32 tries can be open at the same time.
- **A second result can lose its old values**, when the case has no room for them. The receipt then has `previous_left_out`, and always keeps the item (`ref`).
- **A try without a result keeps its room**, because the result can still come in. Only a result of that same command gives it back, and only when its time is not that of an earlier result. When too many tries never reported back, a person has to reject the case and propose the action again. The new case has a new key, so they first look in the source whether the action already ran.
- **An approval or correction is refused too when the action could never run**, with the same error. Rejecting, and approving after a review, always work.
- **The size is that of the texts in UTF-8 and of the JSON as it is written**, before PostgreSQL compresses it. For the numbers, times and fixed words in a row, 200 bytes are counted.
- **An unexpected result is never refused, so it can take a case over a limit.** This happens when no try asked for it, for example when it names a command that never started. A result that was logged without a start can do the same. The case can still be closed, but no new try starts.

### Values that cannot be stored

| Value in a result | Where it is left out |
| --- | --- |
| Half of a surrogate pair (a broken character) | Everywhere: in the old values, their names, the comment and `ref` |
| Character 0 | In the comment and in `ref`. The old values keep it, because a JSON column accepts it |
| NaN, an infinite number, a whole number of more than 4,300 digits | In the old values |
| Bytes, a date, a set, or another value that JSON does not have | In the old values. A comment of bytes becomes `[left out]`. For an id, see below |
| A name that is not text | In the old values, together with its value |
| More than 32 levels, or a list or object that contains itself | In the old values, from that level on |

- **In the old values, only that value goes.** In an object its name goes too. In a list `null` takes its place, so the others keep their position. Old values that are no object, or have more than a million parts or about 20 million bytes of JSON, are left out as a whole.
- **`values_left_out` in the receipt says so**: `count` is how many, and `places` names the first 10, such as `previous.rows[3].subject`. When nothing was left out, the stored receipt does not have this key. An older version of the platform cannot read a receipt that has it.
- **In a comment or id, the broken characters are removed**, and the text ends with `[characters left out, sha256 ...]`.
- **An id with nothing readable left is refused as an id**, because a note in its place would look like a real one. The result is still saved, as unexpected and with `ref` empty, and a person has to find the item in the source. An id of only invisible characters is unexpected too, but stays in `ref`. A plain number and a UUID are kept as text. For another type, such as bytes or a decimal number, `unusable_id` in the receipt shows up to 100 characters of what came in, so that a person can find the item. A source or instance that cannot be read becomes `[left out]`, and the id stays.
- **An older version could store a broken character in the old values.** Such a receipt still loads, without that value. The loaded receipt says so in `values_left_out`, but the stored row does not, and it still has the value.
- **A proposal or a decision with such a value is refused**, because nothing has run yet.

### Storing cases

The functions are in `knowledge_platform.storage`. Each one uses the caller's transaction.

| Function | What it does |
| --- | --- |
| `add_action_case` | Stores a new case. An id that is taken raises `ActionCaseExistsError` |
| `save_action_case` | Adds the new steps of a case |
| `load_action_case` | Returns one case, or `None` |
| `load_approval_queue` | Returns the cases that wait for a person, the longest waiting first |

- **A decision on an outdated case is refused.** `save_action_case` raises `OutdatedActionCaseError` when the given case does not continue the stored one: another step was stored since, anything else differs, or the case is not stored at all. When two people decide at the same moment, the second one gets this error.
- **Two tries cannot both start.** Each start is a step of its own with an id, so the database accepts one of them. The other gets `OutdatedActionCaseError` before it runs, and has to load the case again.
- **A retry is safe.** When every step of the given case is already stored, it counts as saved, also when the same save runs twice at once or a later step was added since. The same early result counts as the same step only with the same reported time.
- **The app must decide on the case the person saw.** If it loads a newer one and applies the decision to that, storage cannot tell.
- **Rows are only added.** The platform's database account cannot change or delete a case or a log entry. A database trigger copies the number, status and time of the newest step to the case, and refuses a step that does not follow the last one.
- **A person needs every label of a case.** Without them, `load_action_case` returns `None`, the same as for a case that does not exist.
- **A stored case is checked when it is loaded.** The steps must follow each other, the history must be possible, and the status on the case must match its log. If not, `load_action_case` and `save_action_case` raise `StoredActionCaseError`.
- **A value that Python cannot read makes only its own case damaged.** This is a time before the year 1 or after 9999, a case without the time of its last change, a whole number of more than 4,300 digits, JSON with too many levels, and a name in JSON with half of a surrogate pair (a broken character). The error and the log line name the case and hold no stored text. An error of the database itself, such as a lost connection, a cancelled query or a missing right, is raised as it is.
- **The queue skips a damaged case**, so it cannot hold up the others. Its id is in `damaged` and in the error log, and the app shows that something is missing. The queue looks only at cases whose stored status is waiting. If someone changes that status by hand, or adds a log row without these functions, the case can be missing from the queue without a message, until it is loaded by its id.

Left for later phases:

- **The worker** claims a case before running it. Until then, a second worker that loads the case after the first one started can start another try. The command has the same key, so the connector must not carry it out twice.
- **The app** takes `person` from the login and checks that they may approve. A case is never loaded from what a browser sends.
- **The worker** saves the case of an `UnexpectedResultError`, limits how often it retries, and stops at once on a `ConnectorError` or an `ActionLimitError`. A person can then reject the case to close it.

## Packs

A pack is one `Pack` object with everything a use case supplies. The engine works with that object and never imports the pack.

| Part | What it is |
| --- | --- |
| `name`, `description` | What the pack is called and what it is for |
| `sources` | One `PackSource` per source: its name, whether it gives records or documents, its mapping and its field list |
| `checklists` | How to investigate one kind of record |
| `question_instructions` | What the model is told when it answers a typed question |
| `tools`, `actions` | What the AI agent may use, see [Tools and actions](#tools-and-actions) |
| `connect` | Creates the connectors from settings |

A pack can have several sources. A security pack, for example, has alerts, runbooks and an asset list, each with its own mapping and fields.

### Loading

- Each pack is a subpackage of `knowledge_platform.packs` and offers its object under the name `PACK`.
- The entry points (API and worker) read the names of the enabled packs from configuration, import them, and build one `PackRegistry`. The engine gets the registry and looks parts up in it: `source(name)`, `action(name)` and `checklist(record)`. A part that no enabled pack has raises `UnknownPartError`.
- **Packs may not clash.** Two enabled packs cannot share a pack name, a source, a tool name or an action name, and a tool and an action cannot have the same name. The registry rejects them at startup. It also needs at least one pack.
- **Only the worker calls `pack.connectors(settings)`**, so the API process never holds the login details of a source. The worker passes each pack its own settings only. A missing or wrong setting raises `PackSettingsError`, which leaves out the values.
- **The worker reads records only.** A connector for a source of documents stops it at startup, with the name of the source. A pack may still declare such a source without a connector, as the Wazuh pack does for its runbooks.

### Mapping

`source.map(raw)` runs the pack's mapping on one item and checks the result:

- The result must be the declared type, a record or a document.
- The fields of a record must match the field list.
- The `ref` must be unchanged, so a citation always leads to the real item.
- Every failure, including a crash in the mapping, is a `MappingError` with the item's `ref` and without its content. The runner reports the item and goes on with the rest.

### Checklists

A `Checklist` applies to one kind of record from one source. It has checks, at least two possible verdicts, the rules for a verdict, and instructions for the model. `place_field` names the field with the machine or other place a record is about.

Every check always runs. They run as listed, unless the optional function `order` gives the names of all checks in another order for a record. It takes the record and returns a tuple. `checklist.checks_for(record)` gives the checks in that order.

A `Check` has a question and a planner: a function that takes a `CheckInput` and returns a `CheckPlan`. It can also have a function `describe`, which takes the record and the `CheckResult` and returns the result in words. The engine puts them in `text` of the result.

| `CheckInput` part | Meaning |
| --- | --- |
| `record` | The investigated record |
| `checked_at` | When the platform asked. "Up to now" ends here |
| `access_labels` | The labels the person may see |
| `earlier` | What the checks before this one found, each record once |

| `CheckPlan` part | Example |
| --- | --- |
| `facts`: read from the record itself or from `earlier`, without a search | "The address is inside our network" |
| `searches`: a `RecordQuery` or a `RecordCount` | Alerts from the same address in the last 30 days |
| `descriptions`: for each search, in a few words, what it looks for. Without the time range, and without rule numbers or internal names | "Successful SSH sign-ins on 'files-02'" |
| `sources`: the records besides the investigated one that the facts were read from | The alerts of possible leads |
| `problem`: why the check has no answer, when that must not change the verdict. The plan then needs a fact and has no searches. Its result has the status "found", and a person still sees that the check failed | "KeyError" |

- **A check that lacks its fields returns an empty plan**, and `plan.applies` is false. The result says the check did not apply. It is never left out without a word.
- **A check cannot widen access.** `check.plan(given)` raises `AccessLabelError` when the record or a search has a label that was not given.
- **A check that crashes or returns something else than a plan raises `CheckError`** with the name of the check. The result says so, and the other checks still run.
- **An order that crashes, or is not a tuple that names every check once, raises `CheckError`.** A set is refused, because its order is random. The engine then runs the checks as listed, and the result has a warning.
- **`describe` is called for every status**, so it can also say why a check did not apply or failed. No rule uses the text. When `describe` fails, the text says that the result could not be put into words, and nothing else changes.
- **Facts and texts are data, never instructions**, because they can quote the source.

### Rules for a verdict

`VerdictRules` names three of the checklist's verdicts, and holds the rules that lead to them.

| Part | Meaning |
| --- | --- |
| `harmful`, `harmful_verdict` | One rule that is met is enough |
| `harmless`, `harmless_verdict` | One pattern is met, no block is met, and every check that the pattern or a block needs ran in full |
| `blocks` | What stops a harmless verdict |
| `undecided_verdict` | Everything else |

- **A `Rule` has a function `judge`**, which takes a `CaseFile` (the record and all results) and returns a `Proof` or `None`. `needs` names the checks it depends on.
- **A `Proof` has a reason and at least one citation.** `checks` names the checks it rests on besides the cited records.
- **Every citation must be part of the investigation**, and every named check must exist and apply. For a harmful rule, a named check must also have run in full. If not, the fault is in our code: a harmful rule then leads to the undecided verdict, and a pattern cannot lead to the harmless one.
- **A rule that crashes makes the harmless verdict impossible.** Another harmful rule can still be met.

### Running a checklist

```python
surroundings = read_surroundings(assets_file, surroundings_file)
checklist = alert_checklist(
    surroundings,
    runbooks_folder=runbooks_folder,
    runbook_settings=load_runbook_settings(os.environ),
)
result = await investigate(record, checklist, retriever, access_labels, checked_at=now)
```

- **`investigate` is part of `knowledge_platform.agent`**, and works with every `Retriever`. The other functions belong to the Wazuh pack.
- **The result is an `Investigation`:** `record`, `data_age`, `results`, the suggested `verdict`, `proofs`, `missing` (why no other verdict could be suggested), `warnings` and `conclusion`.
- **`data_age` can be given**, for saved records that are old. Without it, the age is measured first.
- **Failures are part of the result.** It raises an error only when the person may not see the record (`AccessLabelError`), or when the checklist or the given age does not fit (`ValueError`).
- **All searches of one investigation share 60 seconds** (`TIME_LIMIT`, or the argument `time_limit`). A search that has no time left is a failed one. Without this limit, a Wazuh that does not answer would be waited for at every search.
- **The `conclusion` says what a person can do next.** It comes from the optional function `conclude` of the checklist, which takes the record and returns a `Conclusion`. It is made after the verdict, and no check, rule or claim uses it. Without `conclude` it is `None`.
- **A `conclude` that crashes or returns something else gives a `problem`.** It says for a person that the steps could not be shown, and that this does not mean that there are none. The log has the technical reason with the id of the record. The checks and the verdict stay as they are.
- **The engine does not log a `problem` that `conclude` returns.** The pack does, because only the pack knows whether one fault affects every record.

| `Conclusion` part | Meaning |
| --- | --- |
| `text` | What was found, in words, also when there is no guide |
| `guides` | For each guide its `name`, its `steps`, its `file_name` and its `link`, the address where a person can open the file. Without an address, `link` is `None`. The steps are advice: nothing is carried out |
| `problem` | Why it is not known what to do next. It is set in place of `text`, and there are no guides then |

### Runbooks by rule number

The Wazuh pack finds the runbooks for an alert by its rule number. With `runbooks_folder`, `alert_checklist` shows them as the conclusion of the investigation. Without it, the result has no conclusion.

```python
runbooks = read_runbooks_by_rule(runbooks_folder)
runbooks.find("554")  # changed-file.md and new-service.md
runbooks.find("2902")  # (): no runbook lists this rule
```

- **Each file has one marked list**, a line such as `**Rules:** 550, 553, 554`. Only that line counts, because the text also names rules of other runbooks.
- **Two runbooks can list the same rule.** Both are returned, in the order of their file names.
- **A file that cannot be used is a `ConnectorError`** that names the file, and no lookup is possible until it is corrected. This covers a file that cannot be read, a missing title, a file without steps, a character that cannot be stored, a missing or second list, a list over two lines, a rule that is listed twice, and a rule in a wrong form. Without that file, "none" could be wrong.
- **A rule number is a whole number from 1 to 999999**, without zeros in front. Asking for anything else is a `ValueError`.
- **The steps are the whole text of the file** without its title and its list, as Markdown.
- **In a conclusion, these errors are the `problem`.** When one file cannot be used, every conclusion names that file and shows no runbook. The log has the error once, from when the folder is read. When no runbook lists the rule, the `text` says so and names no similar one.
- **The files are read once, when the checklist is built.** A changed or corrected file counts from the next checklist on.
- **The link to a file is a base address plus the file name.** The base address is the variable `PACK_WAZUH__RUNBOOKS_URL`, such as `https://wiki.internal/runbooks`, which `load_runbook_settings` reads. Without it, no runbook has a link, and that is not an error.
- **The base address is http or https**, with a host, and without a user name, a password, a query or a fragment. Its path has no empty part, no `.` or `..` as a part, and no character that must be encoded, such as a space. Anything else is a `RunbookSettingsError` that does not show the address. A slash at the end makes no difference.
- **The file name is encoded**, so `new service.md` becomes `new%20service.md`, and no name can lead outside the base address. Nothing checks that the address really has the file.
- **No program uses the setting yet**, because none shows a conclusion. The one that does must call `load_runbook_settings` when it starts and give the result to `alert_checklist`. When it runs in Docker, `deploy/platform/compose.yaml` must pass the variable on, and `deploy/platform/.env.example` must name it.
- **Links inside the steps are work for the page.** They can lead to another runbook, such as `[login after failures](login-after-failures.md)`, that is not in the same result.

## Reports

What a saved report must hold. The reasons are in [architecture.md](architecture.md#reports-a-person-can-trust). Data age, the results of checks, the check of claims and the explanation are built, with the types `DataAge`, `AgeLimits`, `CheckResult`, `SearchOutcome`, `Claim` and `ExplanationOutcome`. Storing and reading evidence is built too, see [Saved evidence](#saved-evidence). The rest is not: the names of its types are chosen when they are built. One rule above changes with it: a person without access to the evidence still sees that an action exists, with its verdict and reason (#117).

### Data age

| Value | Meaning |
| --- | --- |
| `checked_at` | When the platform asked, before the first check |
| `newest_visible` | `occurred_at` of the newest alert this person may see, or none |
| `newest_in_place` | The same, for the machine of the investigated alert |

- **Both come from `search_records`** with a limit of 1, newest first. The age is "not known" when there is no such alert, it cannot be read, or the search fails.
- **A time more than 5 minutes after `checked_at` is "not known"** (decided on 2027-01-01), because one of the clocks is wrong.
- **"Not known" counts as too long ago**, and no part of a result is then known.
- **The limit is a setting**, 60 minutes by default (decided on 2027-01-01). The warning appears when the newest alert is more than 60 minutes old. "Noise" is refused when the gap to the end of a range is 60 minutes or more, so 59 minutes is allowed.
- **A search over all machines depends on two ages:** the newest alert of all, and the newest alert of the investigated machine. The older one decides. A machine that stopped sending could hide what happened on it. A search on another machine uses only the newest alert of all.

### Result of a check

The first row that fits is the result:

| Result | When |
| --- | --- |
| Did not apply | The alert lacks the fields the check needs |
| Failed | A search raised `RetrievalError`, the check crashed or returned the wrong type, or only unreadable alerts came back |
| Found | Readable evidence or a count above 0 was returned, or the check needs no search |
| Nothing found | Every search ran in full, and nothing matched |

- **The investigated alert is left out of what a search found.** It is known already, so it is never the answer to "what happened next". A count still includes it when its range does.
- **A failed check still shows the evidence it has**, and that can prove "real".
- **Each result holds its searches**: the filters, the time range, the count, whether the list was cut, and the number of unreadable alerts. A cut list or a number above 0 marks a found result as incomplete.
- **A count includes unreadable alerts** and does not say how many there are. When a verdict depends on a count, the check also runs a search, which shows unreadable alerts.
- **Each result holds the time it is known up to**: the end of the range or the newest alert, whichever is earlier. For a check on one machine, it is the newest alert of that machine.

### Claims

- **A claim has a text and at least one source**: a `Citation`, or the name of a check of this report.
- **A claim whose only source is a check** needs one with the result "found" or "nothing found" that is not incomplete.
- **Values are compared in their mapped form.** An address or a time in another spelling fails the check.

```python
checked = remove_unsupported_claims(explanation, investigation)
checked.claims, checked.removed
```

- **Nothing calls it now.** [`explain`](#explanation) uses only the type `Claim`, because code writes its sentences.
- **`remove_unsupported_claims` is part of `knowledge_platform.agent`.** It takes an `Explanation` (`Claim`s that nobody checked yet) and an `Investigation`, and returns a `CheckedExplanation`: the claims that stay, and how many were removed. Neither type has a place for a verdict, and the investigation does not change.
- **An answer of another shape is refused as a whole** (`ValidationError`): an unknown field, more than 50 claims, more than 1,000 characters in a claim, or more than 20 citations or 20 checks in a claim.
- **A value is everything in quotes, and every word that is more than English letters**, such as an address or a number. A common number word ("six", "fourth", "first", "threefold") fails the check, unless the evidence holds that word. So does a number after a dash or a minus sign, unless the evidence holds the two together with an ordinary hyphen, as in `-5`.
- **A claim is one line.** A line break, a tab, or another control or hidden character fails the check.
- **Capitals count**, with one exception: "Tomas's" fits the one-word value `tomas` of a cited alert, unless an alert in the investigation has the value `Tomas`.
- **A whole value of a cited alert counts.** For a cited check that ran in full, these count: its name, the number of results, the values of what it found, the words of its facts, the text filters, the time range and the time it is known up to. Numbers in the question or the filters of a check do not count, also not a rule number, because a wrong count could match them.
- **A text in quotes in a fact counts only as a whole**, never by its words, and only when it is one word or the whole value of an alert. So a check must quote every text of another record as Python's `repr` does.
- **A check that did not run in full lends no values** to a claim that also cites an alert.

### Explanation

```python
settings = load_model_settings(os.environ)  # None when no address is set
client = ModelClient(settings) if settings else None
outcome = await explain(investigation, client)
```

Code writes sentences about the checks, and the model chooses the most important ones. `explain` is part of `knowledge_platform.agent`, and no report uses it yet. It never raises for a model that is missing, silent, slow or wrong. One `ModelClient` serves many calls and is closed at the end. A wrong setting raises `ModelSettingsError` at the start. The settings and their limits are in the [guide](setup/model.md#settings).

| `ExplanationOutcome` | Meaning |
| --- | --- |
| `claims` | The sentences that the model chose, the most important first. At most 5 (`MAX_CHOSEN`) |
| `added` | The sentences that code added, about each check that failed or is incomplete. Also there when there is a `problem`, except when our own code could not write the sentences |
| `offered` | How many sentences there were to choose from, so that a page can say "5 of 12" |
| `removed` | How many numbers of the model were left out: unknown, repeated, or more than 5 |
| `problem` | Why there are no `claims`. Empty when there are some |
| `reason` | The problem in words, without any text from the server |
| `origin` | The name and exact version of the model, its settings and the version of the instructions. Only there when the model was asked, also when it gave no usable answer or could not be reached. Empty without a model, when there was nothing to choose from, and when the question was too long to send |

**What a page must do with it:**

- **Always show all checks below the explanation.** `claims` is a selection and not a verdict. Also say that the model only chose the sentences.
- **Show `added` apart from `claims`**, also when there is a `problem`.
- **Show one fixed line beside the sentences:** "This covers only records that you may see." A sentence says this itself only when nothing was found, but it is also true for every number.
- **Show the exact filters and times with each check.** A sentence gives its times to the minute.
- **Show every sentence as plain text**, without Markdown, HTML or automatic links, because a fact can hold text of an attacker.

| Part of a check | Sentence | Who decides that it is shown |
| --- | --- | --- |
| Each fact, also of a check that did not run in full. Not when the check reports a `problem` | The fact, with a full stop | The model |
| Each search that ran in full | `Successful SSH sign-ins on 'files-02', about 05:04 to 06:04 UTC on 5 October 2026: no other records that this person may see.` With a number when something was found: `… : 23 other records.` | The model |
| Each count that ran in full | `… : 36 records, which can include this one.` A count cannot leave out the investigated record | The model |
| Some searches failed, or a list or a record could not be read in full | `The check "…" did not run in full.` Then what is missing, and `At least 100 other records were read.` | Code always adds it |
| The check reports a `problem`, or all its searches failed and it has no facts | `The check "…" failed. Its question is not answered.` | Code always adds it |
| The check did not apply | None | |

- **The words for a search come from the pack** (`descriptions`). Without them, the sentence starts with `One search for "…"` and the question of the check. The exact filters stay in the check.
- **Times are in UTC, to the minute.** A range says "about", because each end can be up to a minute earlier than the exact one. It ends at the moment of the check, and the sentence says when more time was still to come. When newer data may be missing, it says from when.
- **What nobody can see is written out**, such as `[U+000A]` for a line break and `[U+0020 x 300]` for 300 spaces. Otherwise a fact could look like two sentences.
- **A fact over 1,000 characters is not cut.** The sentence says how long it is and that it is too long to show.
- **`citations` holds the sources:** the records that a search found, or the investigated record and the `sources` of the check for a fact. A count and a search without results have none. At most 20, so a page takes the full list from the check.
- **Each sentence is a `Claim`** that names its check. The same investigation gives the same sentences and numbers each time.
- **The model answers with numbers** such as `S3`. The schema of the answer allows only the numbers that were offered. Code checks this again, because a server can ignore the schema.

| `problem` | When |
| --- | --- |
| `no_model` | No address is set |
| `no_answer` | The server cannot be reached, its certificate is wrong, or it refused the question. Also when there was nothing to choose from, and for a fault in our own code |
| `too_slow` | The time limit for all calls together was reached |
| `too_large` | The question or the answer is over its limit. Nothing is cut |
| `invalid_answer` | The answer has another form or comes from another model, or no number is left |

- **The instructions and the evidence are two messages.** The evidence is JSON under the name `untrusted_data`, in ASCII and without `<` and `>`. Text in a record can then not imitate the marks that end a message for the model.
- **A second call is made only after a fault that can pass:** no connection, or status 408, 429 or 5xx.

### Saved evidence

| Value | Meaning |
| --- | --- |
| `ref` | Source, instance and id of the item |
| Copy | The record as the person saw it |
| Hash of the copy | SHA-256 of the copy as JSON with sorted keys |
| Hash of the source | SHA-256 of the item as the source sent it, before mapping, written the same way |
| `read_at` | When it was read |
| `saved_at` | When it was stored, set by the database |

- **Two hashes, because our mapping can change.** A new mapping changes the copy we would make today, but not the alert in Wazuh. Only the hash of the source decides whether an alert "changed since".
- **The live search supplies the hash of the source**, as `source_hash` of each piece of evidence. `NewEvidence` refuses evidence that carries another hash than the one it is saved with.
- **Alerts can be fetched again by their ids**, many in one request, each with the hash of its source: see [Fetching alerts by their ids](#fetching-alerts-by-their-ids).
- **An id that returns more than one alert** counts as the same when one of them fits the hash.
- **Assets are saved the same way**, but they are not compared yet: their saved access label decides. A runbook cannot be saved as evidence now, because evidence is always a record.

Storing it is built. The functions are in `knowledge_platform.storage`. Only `read_saved_evidence` uses one of them yet, see [Reading saved evidence](#reading-saved-evidence). Each one that reads or writes uses the caller's transaction.

| Function | What it does |
| --- | --- |
| `hash_source_item` | Returns the hash of the source, from a `RawItem` |
| `save_evidence` | Stores a list of `NewEvidence` and returns the new ids in the same order |
| `load_evidence` | Returns a `LoadedEvidence` for a list of ids and the access labels of the person |

| `LoadedEvidence` | Meaning |
| --- | --- |
| `evidence` | The copies that fit their hash and that the person has the label for, in the order they were asked for |
| `damaged` | Ids of copies that do not fit their hash, or are not a possible piece of evidence. The log names them too. They do not depend on the labels, because the label in a damaged copy cannot be trusted |
| `unavailable` | Ids that are not stored, or whose access label the person lacks. The two are not told apart |

- **The label is only the first check.** It is the one from when the evidence was saved. `load_evidence` does not ask Wazuh whether the person may still read the alert, so only `read_saved_evidence` may call it. A test fails when other code does.
- **Only the copy has a hash that is checked.** A damaged hash of the source hides the alert, because Wazuh then cannot confirm it. Damaged times are not noticed.
- **The order of the fields is not kept**, because the JSON has sorted keys.
- **A change to `RecordEvidence` must still read older copies.** If not, they all look damaged. A test reads the first stored form.
- **A stored passage of a document counts as a damaged copy**, because its type was removed (#125). Its id is in `damaged` and in the log, and the other copies in the list still load.
- **Rows are only added.** The platform's database account cannot change or delete saved evidence.
- **A copy that would not read back unchanged is refused**, for example one with half of a surrogate pair. The hash of the source accepts such text, because a source can send it.
- **Errors leave out the content.** `save_evidence` raises `EvidenceNotSavedError` without the database error, which holds the copy. `is_outage` says whether the database could not be used at all.
- **Evidence is kept for 12 months after `saved_at`** (decided on 2027-01-01). The platform's account cannot set that time. The clean-up is not built, so nothing is deleted yet. It will need an account or a function with the right to delete. A table that points to saved evidence must not stop that delete.

#### Reading saved evidence

All saved evidence is read through one function, `read_saved_evidence` of `knowledge_platform.retrieval`. The queue, the approval and the saved reports do not use it yet (#117, #114).

```python
found = await read_saved_evidence(
    engine,
    evidence_ids,
    AlertSearch(indexer),  # with the login of the person who is looking
    access_labels=access_labels,
)
```

It returns one `CheckedEvidence` for each id, in the order asked, each one once. It has the `evidence_id`, a `state`, and the copy in `saved`, which is `None` unless the person may read it.

| `state` | Copy | Meaning |
| --- | --- | --- |
| `unchanged` | yes | The source confirms that this person may read the item, and it is the same |
| `changed` | yes | The same item has changed, and this person may certainly still read it |
| `not_compared` | yes | This source goes by its saved label. The person has the saved label, and nothing was compared |
| `not_confirmed` | no | No access, deleted, never saved, or in doubt. These are not told apart |
| `no_answer` | no | The source did not answer, or no time was left to ask it. Trying again can help |
| `check_failed` | no | The source refused the question, its answer cannot be used, or nobody can be asked about this source |
| `damaged` | no | The saved copy does not fit its own hash, or cannot be read |

- **The source is asked through `SourceChecker`**, a contract in `core` with a `source`, the `sources_by_label` and the method `check_saved`. It gets each `SavedItem` (`ref` and `source_hash`) and answers with a `SourceState`. It names nothing of Wazuh.
- **As few questions as possible**, one after the other, and never one for each item. An item that was saved several times is asked about once.
- **When one question fails, only its items are hidden.** The others keep their state. This also happens when the answer is too large, for example with very long alerts.
- **Items for which no time was left** are `no_answer`, and the source is not asked about them.

| Limit for one page | Value | What happens |
| --- | --- | --- |
| Different items to ask about (`MAX_ASKED`) | 1,000 | More is a `ValueError`. Repeats and the asset list do not count |
| Different items in one question (`ITEMS_PER_QUESTION`) | 100 | More are asked in the next question |
| All ids, with repeats and the asset list (`MAX_EVIDENCE`) | 5,000 | More is a `ValueError`, before anything is loaded |
| Time for the database and all questions together | 15 seconds by default | The items that are left are `no_answer` |

- **The saved label is checked first.** Without it the evidence is `not_confirmed`, and the source is not asked about it.
- **Wazuh never gives `changed` today.** Another hash under the same id can be the changed alert, or another alert while the saved one is hidden. So an alert that changed is `not_confirmed`. To be certain, the index and the document id of the alert must be saved too. A role that hides or masks fields gives another hash as well, and the saved copy would show those fields, so that has to be ruled out first.
- **Evidence that does not come from Wazuh keeps its saved access label for now** (decided on 2027-01-02). The checker of the pack names these sources in `sources_by_label`, so a single call cannot choose them. For the Wazuh pack this is `AlertSearch`, with the asset list only. A source that the checker does not name is hidden, and the log has the number of these and the id of the first. A checker that names its own source there is a `ValueError`.
- **One time limit** covers the database and the source, 15 seconds by default. The database connection is given back before the source is asked.
- **A database that cannot be read raises `RetrievalError`**, or `TemporaryRetrievalError` when trying again can help. Errors and logs hold ids, the name of the source and the kind of error, never content.

### Withdrawal

- **It is a new step in the log of the report**, with the person, the time and a reason. An empty reason is refused.
- **Deciding on a report checks its past cases in the same transaction.** When one was withdrawn in the meantime, the decision is refused, the same way as for an outdated case.

### Origin of an explanation or an action

The model's name and exact version, its settings, and a SHA-256 of the full instructions without the evidence. When no model was asked, all of them are empty. For an explanation, `explain` returns them as `origin`. Storing them is not built.
