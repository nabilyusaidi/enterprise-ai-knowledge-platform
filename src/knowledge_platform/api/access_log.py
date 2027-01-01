"""Keeps the query of an address out of the server's log."""

import copy
import logging


def leave_out_queries() -> None:
    """A person or a program can put a password into the query by mistake."""
    # Adding the same filter again changes nothing.
    # uvicorn writes the addresses of websockets into its other log.
    for name in ("uvicorn.access", "uvicorn.error"):
        logging.getLogger(name).addFilter(_without_query)


def _without_query(record: logging.LogRecord) -> logging.LogRecord:
    if not isinstance(record.args, tuple):
        return record
    shortened = copy.copy(record)
    shortened.args = tuple(
        part.partition("?")[0] if isinstance(part, str) else part for part in record.args
    )
    return shortened
