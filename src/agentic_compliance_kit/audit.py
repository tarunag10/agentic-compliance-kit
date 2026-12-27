"""Append-only, hash-chained JSONL audit log for compliance events."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> str:
    """Deterministic JSON used for hashing (sorted keys, no whitespace)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_text(canonical_json(value))


def file_sha256(path: str | Path) -> str:
    """SHA-256 of a local file, read in chunks."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AuditLog:
    """Append audit events to a JSONL file with a SHA-256 hash chain."""

    def __init__(self, path: str | Path, clock: Callable[[], str] | None = None) -> None:
        self.path = Path(path)
        self._clock = clock or _utc_now

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"AuditLog(path={str(self.path)!r})"

    def _last_entry(self) -> dict[str, Any] | None:
        if not self.path.exists():
            return None
        last = ""
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = line
        return json.loads(last) if last else None

    def append(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Append ``payload`` as the next entry; returns the stored entry."""
        reserved = {"seq", "timestamp", "prev_hash", "hash"}
        body = {key: value for key, value in payload.items() if key not in reserved}
        last = self._last_entry()
        seq = 1 if last is None else int(last.get("seq", 0)) + 1
        prev_hash = GENESIS_HASH if last is None else str(last.get("hash", GENESIS_HASH))
        entry: dict[str, Any] = {
            "seq": seq,
            "timestamp": self._clock(),
            "prev_hash": prev_hash,
            **body,
        }
        entry["hash"] = sha256_json(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(canonical_json(entry) + "\n")
        return entry

    def record(self, event_type: str, actor: str = "local-user", **fields: Any) -> dict[str, Any]:
        """Record a named event with an actor plus structured fields."""
        if not event_type or not isinstance(event_type, str):
            raise ValueError("event_type must be a non-empty string")
        if not actor or not isinstance(actor, str):
            raise ValueError("actor must be a non-empty string")
        return self.append({**fields, "event": event_type, "actor": actor})

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        result = []
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    result.append(json.loads(line))
        return result

    def verify(self) -> dict[str, Any]:
        """Verify sequence numbers, previous hashes and entry hashes."""
        if not self.path.exists():
            return {"ok": True, "entries": 0, "broken_at": None, "reason": None}
        prev_hash = GENESIS_HASH
        entries = 0
        with self.path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                entries += 1
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return {
                        "ok": False,
                        "entries": entries,
                        "broken_at": entries,
                        "reason": f"line {line_number}: invalid JSON",
                    }
                if entry.get("seq") != entries:
                    return {
                        "ok": False,
                        "entries": entries,
                        "broken_at": entries,
                        "reason": f"line {line_number}: unexpected seq {entry.get('seq')!r}",
                    }
                if entry.get("prev_hash") != prev_hash:
                    return {
                        "ok": False,
                        "entries": entries,
                        "broken_at": entries,
                        "reason": f"line {line_number}: prev_hash mismatch",
                    }
                expected = entry.get("hash")
                body = {key: value for key, value in entry.items() if key != "hash"}
                if expected != sha256_json(body):
                    return {
                        "ok": False,
                        "entries": entries,
                        "broken_at": entries,
                        "reason": f"line {line_number}: hash mismatch",
                    }
                prev_hash = str(expected)
        return {"ok": True, "entries": entries, "broken_at": None, "reason": None}
