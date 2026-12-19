"""Append-only, hash-chained audit log.

Every triage decision is written as a JSON line whose ``prev_hash`` links to the
previous entry, forming a tamper-evident chain (a lightweight approach to the
immutability auditors expect of automated security decisions). ``verify_chain``
re-walks the file and reports the first break, if any.

This is deliberately file-based for the prototype; in production the same record
shape streams to a WORM store or the ServiceNow audit table.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

GENESIS = "0" * 64


def _hash(prev: str, payload: str) -> str:
    return hashlib.sha256((prev + payload).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str = "artifacts/audit.log.jsonl"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                last = json.loads(line)["entry_hash"]
        return last

    def record(self, event: str, data: dict, actor: str = "saisec-pipeline") -> str:
        prev = self._last_hash()
        body = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "event": event,
            "data": data,
            "prev_hash": prev,
        }
        payload = json.dumps(body, sort_keys=True)
        body["entry_hash"] = _hash(prev, payload)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(body) + "\n")
        return body["entry_hash"]

    def verify_chain(self) -> tuple[bool, Optional[int]]:
        """Return (ok, first_bad_line_index)."""
        if not self.path.exists():
            return True, None
        prev = GENESIS
        for idx, line in enumerate(self.path.read_text(encoding="utf-8").splitlines()):
            if not line.strip():
                continue
            rec = json.loads(line)
            stored = rec.pop("entry_hash")
            if rec["prev_hash"] != prev:
                return False, idx
            if _hash(prev, json.dumps(rec, sort_keys=True)) != stored:
                return False, idx
            prev = stored
        return True, None
