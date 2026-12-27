"""Tests for the CLI."""

from __future__ import annotations

import hashlib
import json

from agentic_compliance_kit.cli import main


def test_cli_redact_text(capsys):
    assert main(["redact", "--text", "Email jane@example.com"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["total"] == 1
    assert payload["redacted"] == "Email [EMAIL_REDACTED]"
    assert "not legal advice" in payload["disclaimer"]


def test_cli_redact_file_and_out(capsys, tmp_path):
    source = tmp_path / "in.txt"
    source.write_text("Email jane@example.com\n", encoding="utf-8")
    out = tmp_path / "out.txt"
    assert main(["redact", "--file", str(source), "--out", str(out)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["source"]["path"] == str(source)
    assert out.read_text(encoding="utf-8") == "Email [EMAIL_REDACTED]\n"


def test_cli_redact_missing_file(capsys, tmp_path):
    assert main(["redact", "--file", str(tmp_path / "missing.txt")]) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["error"]["code"] == "read_error"


def test_cli_audit_record_and_verify(capsys, tmp_path):
    log = tmp_path / "audit.jsonl"
    rc = main(
        [
            "audit",
            "record",
            "--log",
            str(log),
            "--event",
            "agent.generated_output",
            "--actor",
            "agent-1",
            "--data",
            '{"output_sha256": "abc"}',
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["entry"]["seq"] == 1
    assert payload["entry"]["output_sha256"] == "abc"

    assert main(["audit", "verify", "--log", str(log)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    log.write_text(log.read_text().replace("agent-1", "someone-else"), encoding="utf-8")
    assert main(["audit", "verify", "--log", str(log)]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False


def test_cli_audit_record_rejects_non_object_data(capsys, tmp_path):
    try:
        main(["audit", "record", "--log", str(tmp_path / "a.jsonl"), "--event", "x", "--data", "[1]"])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("argparse should exit 2")


def test_cli_review_submit_approve_status(capsys, tmp_path):
    state = tmp_path / "reviews.json"
    log = tmp_path / "audit.jsonl"
    payload = tmp_path / "letter.txt"
    payload.write_text("Dear client", encoding="utf-8")
    digest = hashlib.sha256(b"Dear client").hexdigest()

    rc = main(
        [
            "review",
            "submit",
            "--state",
            str(state),
            "--id",
            "R-1",
            "--action",
            "send_letter",
            "--target",
            "matter-1/letter.txt",
            "--payload-file",
            str(payload),
            "--submitted-by",
            "agent-1",
            "--log",
            str(log),
        ]
    )
    assert rc == 0
    item = json.loads(capsys.readouterr().out)["item"]
    assert item["state"] == "pending"
    assert item["payload_sha256"] == digest

    # Self-approval fails with exit 2 and a machine-readable code.
    rc = main(
        [
            "review",
            "transition",
            "--state",
            str(state),
            "--id",
            "R-1",
            "--event",
            "approve",
            "--actor",
            "agent-1",
            "--log",
            str(log),
        ]
    )
    assert rc == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "self_approval"

    rc = main(
        [
            "review",
            "transition",
            "--state",
            str(state),
            "--id",
            "R-1",
            "--event",
            "approve",
            "--actor",
            "human.reviewer",
            "--reason",
            "checked against instructions",
            "--log",
            str(log),
        ]
    )
    assert rc == 0
    approved = json.loads(capsys.readouterr().out)
    assert approved["item"]["state"] == "approved"
    assert approved["audit"]["seq"] == 2

    assert main(["review", "status", "--state", str(state), "--id", "R-1"]) == 0
    assert json.loads(capsys.readouterr().out)["item"]["state"] == "approved"

    assert main(["review", "status", "--state", str(state)]) == 0
    listing = json.loads(capsys.readouterr().out)
    assert listing["count"] == 1

    assert main(["audit", "verify", "--log", str(log)]) == 0
    assert json.loads(capsys.readouterr().out)["entries"] == 2


def test_cli_review_submit_requires_payload(capsys, tmp_path):
    rc = main(
        [
            "review",
            "submit",
            "--state",
            str(tmp_path / "reviews.json"),
            "--id",
            "R-1",
            "--action",
            "a",
            "--target",
            "t",
        ]
    )
    assert rc == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "payload_required"


def test_cli_review_unknown_item(capsys, tmp_path):
    assert main(["review", "status", "--state", str(tmp_path / "r.json"), "--id", "R-9"]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "unknown_review"


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    else:
        raise AssertionError("--version should exit")
    assert "agentic-compliance-kit 0.1.0" in capsys.readouterr().out
