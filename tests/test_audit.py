"""Tests for the audit log."""

from __future__ import annotations

import json

from agentic_compliance_kit.audit import GENESIS_HASH, AuditLog, canonical_json, file_sha256

CLOCK = lambda: "2026-01-01T00:00:00+00:00"  # noqa: E731


def test_record_chains_events(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", clock=CLOCK)
    first = log.record("agent.started", actor="orchestrator", matter="M-1")
    second = log.record("agent.generated_output", actor="agent", output_sha256="a" * 64)
    assert first["seq"] == 1 and first["prev_hash"] == GENESIS_HASH
    assert second["seq"] == 2 and second["prev_hash"] == first["hash"]
    assert first["event"] == "agent.started" and first["actor"] == "orchestrator"
    assert first["matter"] == "M-1"
    assert log.verify() == {"ok": True, "entries": 2, "broken_at": None, "reason": None}
    assert len(log.entries()) == 2


def test_record_validates_event_and_actor(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    for kwargs in ({"event_type": ""}, {"event_type": "x", "actor": ""}):
        try:
            log.record(**kwargs)
        except ValueError:
            pass
        else:
            raise AssertionError("record should reject blank event/actor")


def test_reserved_fields_cannot_be_overridden(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", clock=CLOCK)
    entry = log.record("x", seq=42, timestamp="bad", prev_hash="bad", hash="bad")
    assert entry["seq"] == 1
    assert entry["prev_hash"] == GENESIS_HASH


def test_tamper_reorder_and_truncate_detection(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, clock=CLOCK)
    log.record("a")
    log.record("b")
    original = path.read_text(encoding="utf-8")

    lines = original.splitlines()
    tampered = json.loads(lines[0])
    tampered["event"] = "changed"
    path.write_text("\n".join([canonical_json(tampered), lines[1]]) + "\n", encoding="utf-8")
    assert log.verify()["broken_at"] == 1
    assert "hash mismatch" in log.verify()["reason"]

    path.write_text("\n".join([lines[1], lines[0]]) + "\n", encoding="utf-8")
    assert log.verify()["ok"] is False

    path.write_text(original.splitlines()[0] + "\n", encoding="utf-8")
    assert log.verify() == {"ok": True, "entries": 1, "broken_at": None, "reason": None}
    assert log.record("c")["seq"] == 2


def test_invalid_json_is_reported(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("not-json\n", encoding="utf-8")
    result = AuditLog(path).verify()
    assert result["ok"] is False and "invalid JSON" in result["reason"]


def test_missing_log_verifies_empty(tmp_path):
    assert AuditLog(tmp_path / "missing.jsonl").verify()["entries"] == 0
    assert AuditLog(tmp_path / "missing.jsonl").entries() == []


def test_file_sha256(tmp_path):
    path = tmp_path / "data.txt"
    path.write_bytes(b"abc")
    assert file_sha256(path) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
