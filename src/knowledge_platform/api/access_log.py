"""Keeps the query of an address out of the server's log."""

import copy
import logging

_ACCESS_LOG = "uvicorn.access"
# uvicorn writes the addresses of websockets between its errors and other messages.
_ERROR_LOG = "uvicorn.error"
_WEBSOCKET_LINE = '"WebSocket %s"'


def leave_out_queries() -> None:
    """A person or a program can put a password into the query by mistake."""
    # Adding the same filter again changes nothing.
    for name in (_ACCESS_LOG, _ERROR_LOG):
        logging.getLogger(name).addFilter(_without_query)


def _without_query(record: logging.LogRecord) -> logging.LogRecord:
    has_address = record.name == _ACCESS_LOG or _WEBSOCKET_LINE in str(record.msg)
    if not has_address or not isinstance(record.args, tuple):
        return record
    shortened = copy.copy(record)
    shortened.args = tuple(
        part.partition("?")[0] if isinstance(part, str) else part for part in record.args
    )
    return shortened
