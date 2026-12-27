"""Command-line interface: ``python -m agentic_compliance_kit``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import DISCLAIMER, __version__
from .audit import AuditLog, file_sha256
from .redact import RedactionError, redact_text
from .review import TRANSITIONS, ReviewError, ReviewGate


def _emit(payload: Any) -> None:
    json.dump(payload, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def _failure(code: str, message: str, details: list[str] | None = None) -> dict[str, Any]:
    return {"ok": False, "error": {"code": code, "message": message, "details": details or []}}


def _parse_object(raw: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise argparse.ArgumentTypeError(f"--data must be valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise argparse.ArgumentTypeError("--data must be a JSON object")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentic-compliance-kit",
        description="Audit logs, human-review gates and PII redaction for compliance agents.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # redact -------------------------------------------------------------
    redact = sub.add_parser("redact", help="redact PII/secrets from text or a file")
    source = redact.add_mutually_exclusive_group(required=True)
    source.add_argument("--text", help="text to redact")
    source.add_argument("--file", help="UTF-8 file to redact")
    redact.add_argument("--out", help="write the redacted text to this file")

    # audit --------------------------------------------------------------
    audit = sub.add_parser("audit", help="append-only hash-chained audit log")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)

    record = audit_sub.add_parser("record", help="append one event")
    record.add_argument("--log", required=True, help="JSONL audit log path")
    record.add_argument("--event", required=True, help="event type, e.g. agent.generated_output")
    record.add_argument("--actor", default="local-user")
    record.add_argument("--data", type=_parse_object, default={}, help="JSON object of event fields")

    verify = audit_sub.add_parser("verify", help="verify the hash chain")
    verify.add_argument("--log", required=True)

    # review -------------------------------------------------------------
    review = sub.add_parser("review", help="human-review gate")
    review_sub = review.add_subparsers(dest="review_command", required=True)

    submit = review_sub.add_parser("submit", help="submit an output for review")
    submit.add_argument("--state", default="reviews.json", help="review state file")
    submit.add_argument("--id", required=True, dest="review_id")
    submit.add_argument("--action", required=True, help="e.g. send_client_email")
    submit.add_argument("--target", required=True, help="e.g. matter-1234/letter.txt")
    submit.add_argument("--payload-sha256", help="SHA-256 of the generated output")
    submit.add_argument("--payload-file", help="compute payload SHA-256 from this local file")
    submit.add_argument("--submitted-by", default="local-user")
    submit.add_argument("--log", help="append audit events to this JSONL log")

    transition = review_sub.add_parser("transition", help="approve, reject, request changes, ...")
    transition.add_argument("--state", default="reviews.json")
    transition.add_argument("--id", required=True, dest="review_id")
    transition.add_argument("--event", required=True, choices=sorted(TRANSITIONS))
    transition.add_argument("--actor", required=True, help="named reviewer")
    transition.add_argument("--reason", help="required to reject or request changes")
    transition.add_argument(
        "--allow-self-approval",
        action="store_true",
        help="allow the submitter to approve their own output (default: four-eyes)",
    )
    transition.add_argument("--log", help="append audit events to this JSONL log")

    status = review_sub.add_parser("status", help="show one item or list all")
    status.add_argument("--state", default="reviews.json")
    status.add_argument("--id", dest="review_id")

    return parser


def _cmd_redact(args: argparse.Namespace) -> int:
    if args.text is not None:
        text = args.text
        source = {"kind": "text"}
    else:
        path = Path(args.file)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            _emit(_failure("read_error", f"could not read {path}: {exc}"))
            return 2
        source = {"kind": "file", "path": str(path)}
    try:
        result = redact_text(text)
    except RedactionError as exc:
        _emit(_failure("invalid_input", str(exc)))
        return 2
    if args.out:
        try:
            Path(args.out).write_text(result["redacted"], encoding="utf-8")
        except OSError as exc:
            _emit(_failure("write_error", f"could not write {args.out}: {exc}"))
            return 2
        source["output_path"] = str(args.out)
    _emit(
        {
            "ok": True,
            "source": source,
            "counts": result["counts"],
            "total": result["total"],
            "labels": result["labels"],
            "redacted": result["redacted"],
            "disclaimer": DISCLAIMER,
        }
    )
    return 0


def _build_gate(args: argparse.Namespace) -> ReviewGate:
    audit_log = AuditLog(args.log) if getattr(args, "log", None) else None
    return ReviewGate(
        args.state,
        audit_log=audit_log,
        allow_self_approval=bool(getattr(args, "allow_self_approval", False)),
    )


def _cmd_review(args: argparse.Namespace) -> int:
    try:
        if args.review_command == "submit":
            payload_sha = args.payload_sha256
            if args.payload_file:
                try:
                    payload_sha = file_sha256(args.payload_file)
                except OSError as exc:
                    _emit(_failure("read_error", f"could not read {args.payload_file}: {exc}"))
                    return 2
            elif not payload_sha:
                _emit(
                    _failure(
                        "payload_required",
                        "provide --payload-sha256 or --payload-file",
                    )
                )
                return 2
            result = _build_gate(args).submit(
                args.review_id,
                args.action,
                args.target,
                payload_sha,
                submitted_by=args.submitted_by,
            )
        elif args.review_command == "transition":
            result = _build_gate(args).transition(
                args.review_id,
                args.event,
                actor=args.actor,
                reason=args.reason,
                allow_self_approval=args.allow_self_approval,
            )
        else:
            gate = ReviewGate(args.state)
            result = gate.status(args.review_id) if args.review_id else gate.list_items()
    except ReviewError as exc:
        _emit({"ok": False, "error": exc.to_dict()})
        return 2
    _emit(result)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "redact":
        return _cmd_redact(args)

    if args.command == "audit":
        if args.audit_command == "record":
            log = AuditLog(args.log)
            entry = log.record(args.event, actor=args.actor, **args.data)
            _emit({"ok": True, "entry": entry, "log": args.log})
            return 0
        log = AuditLog(args.log)
        result = log.verify()
        _emit(result)
        return 0 if result["ok"] else 1

    if args.command == "review":
        return _cmd_review(args)

    parser.error(f"unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
