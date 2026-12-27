"""Tests for the human-review gate state machine."""

from __future__ import annotations

import json

from agentic_compliance_kit.audit import AuditLog
from agentic_compliance_kit.review import ReviewError, ReviewGate

SHA = "a" * 64
CLOCK = lambda: "2026-01-01T00:00:00+00:00"  # noqa: E731


def gate(tmp_path, **kwargs):
    return ReviewGate(tmp_path / "reviews.json", clock=CLOCK, **kwargs)


def submit(gate_, review_id="R-1", submitted_by="agent"):
    return gate_.submit(
        review_id, "send_client_email", "matter-1/letter.txt", SHA, submitted_by=submitted_by
    )


def expect_error(code, func, *args, **kwargs):
    try:
        func(*args, **kwargs)
    except ReviewError as exc:
        assert exc.code == code, exc.to_dict()
        return exc
    raise AssertionError(f"expected ReviewError({code})")


def test_submit_creates_pending_item(tmp_path):
    result = submit(gate(tmp_path))
    assert result["ok"] is True
    item = result["item"]
    assert item["state"] == "pending"
    assert item["payload_sha256"] == SHA
    assert item["history"][0]["event"] == "submit"
    assert item["history"][0]["from"] is None


def test_submit_validation_errors_are_specific(tmp_path):
    exc = expect_error(
        "invalid_submission",
        gate(tmp_path).submit,
        "bad id!",
        " ",
        "",
        "xyz",
        submitted_by="",
    )
    assert "id: use 1-64 chars from letters" in exc.details[0]
    assert "action: must not be blank" in exc.details
    assert "target: must not be blank" in exc.details
    assert "payload_sha256: must be 64 hexadecimal characters" in exc.details
    assert "submitted_by: must not be blank" in exc.details


def test_duplicate_id_rejected(tmp_path):
    g = gate(tmp_path)
    submit(g)
    expect_error("duplicate_review", submit, g)


def test_approval_requires_different_reviewer(tmp_path):
    g = gate(tmp_path)
    submit(g)
    exc = expect_error(
        "self_approval", g.transition, "R-1", "approve", actor="agent"
    )
    assert "four-eyes" in exc.message
    result = g.transition("R-1", "approve", actor="human.reviewer")
    assert result["item"]["state"] == "approved"
    assert result["item"]["history"][-1]["actor"] == "human.reviewer"
    assert result["item"]["history"][-1]["from"] == "pending"


def test_allow_self_approval_override(tmp_path):
    g = gate(tmp_path, allow_self_approval=True)
    submit(g)
    assert g.transition("R-1", "approve", actor="agent")["item"]["state"] == "approved"


def test_transition_requires_named_actor(tmp_path):
    g = gate(tmp_path)
    submit(g)
    expect_error("actor_required", g.transition, "R-1", "approve", actor="  ")


def test_reject_and_request_changes_require_reason(tmp_path):
    g = gate(tmp_path)
    submit(g)
    expect_error("reason_required", g.transition, "R-1", "reject", actor="reviewer")
    expect_error("reason_required", g.transition, "R-1", "request_changes", actor="reviewer")
    rejected = g.transition("R-1", "reject", actor="reviewer", reason="wrong addressee")
    assert rejected["item"]["state"] == "rejected"
    assert rejected["item"]["history"][-1]["reason"] == "wrong addressee"


def test_request_changes_resubmit_then_approve(tmp_path):
    g = gate(tmp_path)
    submit(g)
    g.transition("R-1", "request_changes", actor="reviewer", reason="fix date")
    assert g.status("R-1")["item"]["state"] == "changes_requested"
    g.transition("R-1", "resubmit", actor="agent")
    assert g.status("R-1")["item"]["state"] == "pending"
    result = g.transition("R-1", "approve", actor="reviewer")
    assert result["item"]["state"] == "approved"
    events = [entry["event"] for entry in result["item"]["history"]]
    assert events == ["submit", "request_changes", "resubmit", "approve"]


def test_approved_and_rejected_are_terminal(tmp_path):
    g = gate(tmp_path)
    submit(g)
    g.transition("R-1", "approve", actor="reviewer")
    expect_error("invalid_transition", g.transition, "R-1", "approve", actor="reviewer")
    expect_error("invalid_transition", g.transition, "R-1", "reject", actor="reviewer", reason="x")
    submit(g, "R-2")
    g.transition("R-2", "reject", actor="reviewer", reason="x")
    expect_error("invalid_transition", g.transition, "R-2", "approve", actor="reviewer")


def test_unknown_review_and_event(tmp_path):
    g = gate(tmp_path)
    exc = expect_error("unknown_review", g.transition, "R-9", "approve", actor="reviewer")
    assert "known ids: (none)" in exc.details[0]
    submit(g)
    exc = expect_error("unknown_event", g.transition, "R-1", "publish", actor="reviewer")
    assert "valid events:" in exc.details[0]


def test_state_persists_across_instances(tmp_path):
    path = tmp_path / "reviews.json"
    first = ReviewGate(path, clock=CLOCK)
    submit(first)
    first.transition("R-1", "approve", actor="reviewer")
    second = ReviewGate(path)
    assert second.status("R-1")["item"]["state"] == "approved"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["version"] == 1
    assert data["items"]["R-1"]["state"] == "approved"
    assert first.state_hash() == second.state_hash()


def test_corrupt_state_file_raises(tmp_path):
    path = tmp_path / "reviews.json"
    path.write_text("{oops", encoding="utf-8")
    try:
        ReviewGate(path)
    except ReviewError as exc:
        assert exc.code == "corrupt_state"
    else:
        raise AssertionError("corrupt state should raise")


def test_list_items_sorted(tmp_path):
    g = gate(tmp_path)
    submit(g, "R-2")
    submit(g, "R-1")
    listing = g.list_items()
    assert listing["count"] == 2
    assert [item["id"] for item in listing["items"]] == ["R-1", "R-2"]


def test_transitions_are_audited(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl", clock=CLOCK)
    g = gate(tmp_path, audit_log=audit)
    submitted = submit(g)
    assert submitted["audit"]["seq"] == 1
    approved = g.transition("R-1", "approve", actor="reviewer")
    assert approved["audit"]["seq"] == 2
    entries = audit.entries()
    assert [entry["event"] for entry in entries] == ["review_submitted", "review_transition"]
    assert entries[1]["from_state"] == "pending" and entries[1]["to_state"] == "approved"
    assert entries[1]["payload_sha256"] == SHA
    assert audit.verify()["entries"] == 2
