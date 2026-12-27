"""Deterministic evals for agentic-compliance-kit (no network, no LLM)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from agentic_compliance_kit.audit import AuditLog  # noqa: E402
from agentic_compliance_kit.cli import main  # noqa: E402
from agentic_compliance_kit.redact import RedactionError, redact_text  # noqa: E402
from agentic_compliance_kit.review import ReviewError, ReviewGate  # noqa: E402

MISSING = object()


def matches(actual: Any, expected: Any) -> bool:
    if isinstance(expected, dict):
        if set(expected) == {"$contains"}:
            needle = expected["$contains"]
            if isinstance(actual, str):
                return isinstance(needle, str) and needle in actual
            if isinstance(actual, list):
                if isinstance(needle, str):
                    return any(isinstance(item, str) and needle in item for item in actual)
                return any(matches(item, needle) for item in actual)
            return False
        if set(expected) == {"$len"}:
            try:
                return len(actual) == expected["$len"]
            except TypeError:
                return False
        if set(expected) == {"$gte"}:
            return isinstance(actual, (int, float)) and actual >= expected["$gte"]
        if not isinstance(actual, dict):
            return False
        return all(matches(actual.get(key, MISSING), value) for key, value in expected.items())
    if isinstance(expected, list):
        return (
            isinstance(actual, list)
            and len(actual) == len(expected)
            and all(matches(a, e) for a, e in zip(actual, expected, strict=True))
        )
    return actual == expected


def _review_flow(case: dict[str, Any], tmp: Path) -> tuple[bool, str]:
    audit = AuditLog(tmp / "audit.jsonl")
    gate = ReviewGate(tmp / "reviews.json", audit_log=audit)
    result: dict[str, Any] = {}
    try:
        for step in case["steps"]:
            if step["op"] == "submit":
                result = gate.submit(
                    step["id"],
                    step["action"],
                    step["target"],
                    step["payload_sha256"],
                    submitted_by=step.get("submitted_by", "local-user"),
                )
            else:
                result = gate.transition(
                    step["id"],
                    step["event"],
                    actor=step.get("actor", ""),
                    reason=step.get("reason"),
                    allow_self_approval=step.get("allow_self_approval"),
                )
    except ReviewError as exc:
        result = {"ok": False, "error": exc.to_dict()}
    result["audit_verify"] = audit.verify()
    ok = matches(result, case["expect"])
    return ok, json.dumps(result, sort_keys=True)[:500]


def run_case(case: dict[str, Any], tmp: Path) -> tuple[bool, str]:
    kind = case["kind"]
    if kind == "redact":
        try:
            result = {"ok": True, **redact_text(case["text"])}
        except RedactionError as exc:
            result = {"ok": False, "error": {"code": "invalid_input", "message": str(exc)}}
        return matches(result, case["expect"]), json.dumps(result, sort_keys=True)[:400]

    if kind == "review_flow":
        return _review_flow(case, tmp)

    if kind == "audit_tamper":
        path = tmp / "audit.jsonl"
        log = AuditLog(path)
        log.record("agent.generated_output", actor="agent", output_sha256="a" * 64)
        log.record("human.reviewed", actor="reviewer")
        lines = path.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[1])
        entry["event"] = "tampered"
        lines[1] = json.dumps(entry)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result = log.verify()
        return matches(result, case["expect"]), json.dumps(result, sort_keys=True)

    if kind == "cli":
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = main(case["args"])
        output = buffer.getvalue()
        ok = exit_code == case["expect_exit"]
        if ok and case.get("expect_json") is not None:
            ok = matches(json.loads(output), case["expect_json"])
        return ok, output.strip()[:400]

    raise ValueError(f"unknown eval kind {kind!r}")


def main_evals() -> int:
    cases = sorted((ROOT / "evals" / "cases").glob("*.json"))
    failures = 0
    for case_file in cases:
        case = json.loads(case_file.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp_name:
            try:
                ok, detail = run_case(case, Path(tmp_name))
            except Exception as exc:  # noqa: BLE001
                ok, detail = False, f"{type(exc).__name__}: {exc}"
        print(f"{'PASS' if ok else 'FAIL'} {case['name']}" + ("" if ok else f" :: {detail}"))
        if not ok:
            failures += 1
    print(f"\n{len(cases) - failures}/{len(cases)} eval cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main_evals())
