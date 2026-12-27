"""Human-review gate: a small, persisted state machine.

States: ``pending``, ``changes_requested``, ``approved``, ``rejected``,
``cancelled``. ``approved`` and ``rejected`` are terminal.

Defaults that encode the safety model:

- a reviewer must be named;
- rejecting or requesting changes requires a reason;
- the reviewer must differ from the submitter (four-eyes control) unless
  ``allow_self_approval=True`` is passed explicitly;
- every transition is stored in the item's history and, when an audit log is
  configured, recorded as an audit event.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLog, sha256_json

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")

PENDING = "pending"
CHANGES_REQUESTED = "changes_requested"
APPROVED = "approved"
REJECTED = "rejected"
CANCELLED = "cancelled"

TRANSITIONS: dict[str, dict[str, Any]] = {
    "approve": {"from": {PENDING, CHANGES_REQUESTED}, "to": APPROVED, "requires_reason": False},
    "reject": {"from": {PENDING, CHANGES_REQUESTED}, "to": REJECTED, "requires_reason": True},
    "request_changes": {
        "from": {PENDING},
        "to": CHANGES_REQUESTED,
        "requires_reason": True,
    },
    "resubmit": {"from": {CHANGES_REQUESTED}, "to": PENDING, "requires_reason": False},
    "cancel": {"from": {PENDING, CHANGES_REQUESTED}, "to": CANCELLED, "requires_reason": False},
}

STATE_SCHEMA_VERSION = 1


class ReviewError(ValueError):
    """Validation or transition error with a stable machine-readable code."""

    def __init__(self, code: str, message: str, details: list[str] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or []

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class ReviewItem:
    id: str
    action: str
    target: str
    payload_sha256: str
    submitted_by: str
    state: str = PENDING
    created_at: str = ""
    updated_at: str = ""
    history: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action,
            "target": self.target,
            "payload_sha256": self.payload_sha256,
            "submitted_by": self.submitted_by,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "history": self.history,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ReviewItem":
        return cls(
            id=str(data["id"]),
            action=str(data["action"]),
            target=str(data["target"]),
            payload_sha256=str(data["payload_sha256"]),
            submitted_by=str(data["submitted_by"]),
            state=str(data["state"]),
            created_at=str(data.get("created_at", "")),
            updated_at=str(data.get("updated_at", "")),
            history=list(data.get("history", [])),
        )


class ReviewGate:
    """Submit review items and move them through human-review transitions."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        audit_log: AuditLog | None = None,
        clock: Callable[[], str] | None = None,
        allow_self_approval: bool = False,
    ) -> None:
        self.path = None if path is None else Path(path)
        self.audit_log = audit_log
        self._clock = clock or _utc_now
        self.allow_self_approval = allow_self_approval
        self._items: dict[str, ReviewItem] = {}
        if self.path is not None and self.path.exists():
            self._load()

    # -- persistence -----------------------------------------------------
    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            items = data.get("items", {})
            self._items = {key: ReviewItem.from_dict(value) for key, value in items.items()}
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ReviewError(
                "corrupt_state", f"could not read review state {self.path}: {exc}"
            ) from exc

    def _save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": STATE_SCHEMA_VERSION,
            "items": {key: item.to_dict() for key, item in sorted(self._items.items())},
        }
        tmp_path = self.path.with_name(self.path.name + ".tmp")
        tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp_path, self.path)

    # -- helpers ---------------------------------------------------------
    def _require_item(self, review_id: str) -> ReviewItem:
        item = self._items.get(review_id)
        if item is None:
            raise ReviewError(
                "unknown_review", f"no review item with id {review_id!r}", [f"known ids: {', '.join(sorted(self._items)) or '(none)'}"]
            )
        return item

    def _result(self, item: ReviewItem, audit_entry: dict[str, Any] | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {"ok": True, "item": item.to_dict()}
        if audit_entry is not None:
            result["audit"] = {"seq": audit_entry["seq"], "hash": audit_entry["hash"]}
        return result

    # -- operations ------------------------------------------------------
    def submit(
        self,
        review_id: str,
        action: str,
        target: str,
        payload_sha256: str,
        *,
        submitted_by: str = "local-user",
    ) -> dict[str, Any]:
        """Create a ``pending`` review item. ``payload_sha256`` identifies the output."""
        errors: list[str] = []
        if not _ID_RE.match(review_id or ""):
            errors.append("id: use 1-64 chars from letters, digits, '_', '-', '.'")
        if not action or not action.strip():
            errors.append("action: must not be blank")
        if not target or not target.strip():
            errors.append("target: must not be blank")
        if not _SHA_RE.match(payload_sha256 or ""):
            errors.append("payload_sha256: must be 64 hexadecimal characters")
        if not submitted_by or not submitted_by.strip():
            errors.append("submitted_by: must not be blank")
        if errors:
            raise ReviewError("invalid_submission", "invalid review submission", errors)
        if review_id in self._items:
            raise ReviewError("duplicate_review", f"review item {review_id!r} already exists")

        now = self._clock()
        item = ReviewItem(
            id=review_id,
            action=action.strip(),
            target=target.strip(),
            payload_sha256=payload_sha256.lower(),
            submitted_by=submitted_by.strip(),
            state=PENDING,
            created_at=now,
            updated_at=now,
            history=[
                {
                    "event": "submit",
                    "from": None,
                    "to": PENDING,
                    "actor": submitted_by.strip(),
                    "reason": None,
                    "timestamp": now,
                }
            ],
        )
        self._items[review_id] = item
        self._save()
        audit_entry = None
        if self.audit_log is not None:
            audit_entry = self.audit_log.record(
                "review_submitted",
                actor=item.submitted_by,
                review_id=item.id,
                action=item.action,
                target=item.target,
                payload_sha256=item.payload_sha256,
            )
        return self._result(item, audit_entry)

    def transition(
        self,
        review_id: str,
        event: str,
        *,
        actor: str = "",
        reason: str | None = None,
        allow_self_approval: bool | None = None,
    ) -> dict[str, Any]:
        """Apply ``event`` to a review item. See ``TRANSITIONS`` for allowed events."""
        item = self._require_item(review_id)
        rule = TRANSITIONS.get(event)
        if rule is None:
            raise ReviewError(
                "unknown_event",
                f"unknown review event {event!r}",
                [f"valid events: {', '.join(sorted(TRANSITIONS))}"],
            )
        if item.state not in rule["from"]:
            raise ReviewError(
                "invalid_transition",
                f"cannot {event} a review in state {item.state!r}",
                [f"allowed from: {', '.join(sorted(rule['from']))}"],
            )
        if not actor or not actor.strip():
            raise ReviewError("actor_required", "a named reviewer is required")
        clean_reason = None if reason is None else reason.strip()
        if rule["requires_reason"] and not clean_reason:
            raise ReviewError("reason_required", f"a reason is required to {event}")
        self_approval_allowed = (
            self.allow_self_approval if allow_self_approval is None else allow_self_approval
        )
        if event == "approve" and not self_approval_allowed and actor.strip() == item.submitted_by:
            raise ReviewError(
                "self_approval",
                "approver must differ from submitter (four-eyes control); pass "
                "allow_self_approval to override",
                [f"submitter: {item.submitted_by}"],
            )

        now = self._clock()
        previous = item.state
        item.state = rule["to"]
        item.updated_at = now
        item.history.append(
            {
                "event": event,
                "from": previous,
                "to": item.state,
                "actor": actor.strip(),
                "reason": clean_reason,
                "timestamp": now,
            }
        )
        self._save()
        audit_entry = None
        if self.audit_log is not None:
            audit_entry = self.audit_log.record(
                "review_transition",
                actor=actor.strip(),
                review_id=item.id,
                event=event,
                from_state=previous,
                to_state=item.state,
                reason=clean_reason,
                payload_sha256=item.payload_sha256,
            )
        return self._result(item, audit_entry)

    def status(self, review_id: str) -> dict[str, Any]:
        item = self._require_item(review_id)
        return {"ok": True, "item": item.to_dict()}

    def list_items(self) -> dict[str, Any]:
        return {
            "ok": True,
            "count": len(self._items),
            "items": [item.to_dict() for item in sorted(self._items.values(), key=lambda i: i.id)],
        }

    def state_hash(self) -> str:
        """Hash of the current persisted item set (handy for evidence records)."""
        return sha256_json({key: item.to_dict() for key, item in sorted(self._items.items())})
