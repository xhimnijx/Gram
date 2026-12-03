"""Structured logging: one JSON object per line, to stderr and to a file.

A harness that only prints to the console is undebuggable once it is packaged and
double-clicked, because there is nothing to look at afterwards. Every event carries
a timestamp, a name and whatever fields matter, and lands in both places.

**The record shape is a contract** (PLAN O-4 documents it for log shipping): every line is
one JSON object with at least

* ``ts``    -- UTC, second resolution, ``YYYY-MM-DDTHH:MM:SS`` (no timezone suffix; the
  value is always UTC, ``time.gmtime``);
* ``event`` -- a dotted name, the stable field to filter or alert on (``rpc.rate_limited``,
  ``chain.ready``, ``tx.accepted`` ...);
* ``level`` -- ``debug`` / ``info`` / ``warn`` / ``error``. Since O-4 this is WRITTEN, not
  only used as a filter: a log shipper cannot derive severity from the event name alone,
  and an operator who asks "show me every error from last night" needs the field present;

plus whatever event-specific fields the call site passes. The list of event names is
open (each call site names its own); fields are added over time, so a shipper must not
assume a closed schema. No event carries the wallet passphrase, the bearer token, or a
private key -- ``tests/test_testnet_rpc_auth.py`` and ``test_testnet_no_secret_output.py``
enforce that for the credential cases.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from .permissions import ensure_private_directory

LEVELS = {"debug": 10, "info": 20, "warn": 30, "error": 40}


class Log:
    """A minimal JSONL logger. No handlers, no configuration file, no magic."""

    def __init__(self, path: Path | None = None, level: str = "info", stream=None) -> None:
        self.path = Path(path) if path is not None else None
        self.threshold = LEVELS.get(str(level).lower(), 20)
        self.stream = stream if stream is not None else sys.stderr
        if self.path is not None:
            # PLAN O-3 F1: the log lives in the data directory, beside the node key and the
            # keystore; create that directory owner-only rather than 0755.
            ensure_private_directory(self.path.parent)

    def event(self, name: str, level: str = "info", **fields) -> dict:
        severity = LEVELS.get(level, 20)
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "event": name,
            # O-4: the level is part of the record, not just the filter. An aggregator that
            # only sees `event` cannot answer "errors in the last hour" without a mapping of
            # every event name a future call site invents.
            "level": level if level in LEVELS else "info",
        }
        record.update({key: value for key, value in fields.items()})
        if severity >= self.threshold:
            line = json.dumps(record, default=str, sort_keys=True)
            try:
                print(line, file=self.stream, flush=True)
            except (OSError, ValueError):
                pass
            if self.path is not None:
                try:
                    with self.path.open("a", encoding="utf-8") as handle:
                        handle.write(line + "\n")
                except OSError:
                    pass
        return record
