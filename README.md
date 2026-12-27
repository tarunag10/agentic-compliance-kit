# agentic-compliance-kit

[![CI](https://github.com/tarunag10/agentic-compliance-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/tarunag10/agentic-compliance-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Open-source toolkit for compliance-oriented AI agents, audit logs, and human
review flows.

A small, dependency-free starter kit in Python 3.10+: an append-only
hash-chained audit log, a persisted human-review gate state machine with a
four-eyes default, and deterministic PII/secret redaction. Runs locally; no
network, no database, no LLM, no third-party runtime dependencies.

## What this is

- **Audit log** - `AuditLog` appends events to JSONL with a SHA-256 hash chain
  and `verify()` reports the first broken entry.
- **Human-review gate** - `ReviewGate` persists review items through
  `pending -> changes_requested -> pending -> approved/rejected/cancelled`, with
  named reviewers, required reasons, a four-eyes default, and full history.
- **PII redaction** - `redact_text` / `redact_obj` replace emails, UK postcodes,
  UK phones, UK National Insurance numbers, Luhn-valid cards, mod-97-valid
  IBANs, and common token shapes with `[LABEL_REDACTED]` placeholders.
- **CLI** - `redact`, `audit record|verify`, `review submit|transition|status`.

## What this is not

- Not a compliance management system, GRC platform, or record of processing.
- Not a PII detector for every jurisdiction; the bundled rules are heuristics.
- Not legal advice and not a compliance determination.
- No network, no LLM, no automatic sending: a human applies the approved output.

## Install

Requires Python 3.10 or newer.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

Or with uv:

```bash
uv venv
uv pip install -e ".[dev]"
```

Without installing: `PYTHONPATH=src python3 -m agentic_compliance_kit --help`.

## Usage

### Redact PII and secrets

```bash
agentic-compliance-kit redact --text "Email jane@example.com or call 020 7946 0958."
```

```json
{
  "ok": true,
  "source": {"kind": "text"},
  "counts": {"EMAIL": 1, "PHONE": 1},
  "total": 2,
  "labels": ["EMAIL", "PHONE"],
  "redacted": "Email [EMAIL_REDACTED] or call [PHONE_REDACTED].",
  "disclaimer": "Example output for compliance workflows; not legal advice. A qualified human reviewer must verify results before relying on them."
}
```

Use `--file input.txt` and optional `--out redacted.txt` to write the redacted
text. `redact_text` returns counts and never modifies the source.

### Append and verify an audit log

```bash
agentic-compliance-kit audit record --log audit.jsonl \
  --event agent.generated_output --actor agent-1 \
  --data '{"output_sha256": "aaaa...64 hex..."}'

agentic-compliance-kit audit verify --log audit.jsonl
# {"ok": true, "entries": 1, "broken_at": null, "reason": null}
```

Each entry stores `seq`, `timestamp`, `prev_hash`, `hash`, `event`, `actor`,
and your structured fields. Editing, reordering, or dropping a line makes
verification fail and the command exits 1.

### Human-review gate

```bash
# 1. Agent submits generated output (hash of the exact bytes to approve)
agentic-compliance-kit review submit --state reviews.json --id R-1 \
  --action send_letter --target matter-1/letter.txt \
  --payload-file letter.txt --submitted-by agent-1 --log audit.jsonl

# 2. Named human reviewer approves (must differ from submitter by default)
agentic-compliance-kit review transition --state reviews.json --id R-1 \
  --event approve --actor human.reviewer --log audit.jsonl

# 3. Inspect one item or list all
agentic-compliance-kit review status --state reviews.json --id R-1
agentic-compliance-kit review status --state reviews.json
```

`--event` accepts `approve`, `reject`, `request_changes`, `resubmit`, `cancel`.
`reject` and `request_changes` require `--reason`. Approving with the submitter
as reviewer fails with `error.code: "self_approval"` unless
`--allow-self-approval` is passed. State is written atomically to `reviews.json`
and every transition can be mirrored to the audit log with `--log`.

```json
{
  "ok": true,
  "item": {
    "id": "R-1",
    "state": "approved",
    "payload_sha256": "9dd0cd53...",
    "submitted_by": "agent-1",
    "history": [
      {"event": "submit", "from": null, "to": "pending", "actor": "agent-1", "reason": null},
      {"event": "approve", "from": "pending", "to": "approved", "actor": "human.reviewer", "reason": null}
    ]
  },
  "audit": {"seq": 2, "hash": "..."}
}
```

### Library

```python
from agentic_compliance_kit.audit import AuditLog
from agentic_compliance_kit.redact import redact_text
from agentic_compliance_kit.review import ReviewGate

audit = AuditLog("audit.jsonl")
gate = ReviewGate("reviews.json", audit_log=audit)
gate.submit("R-1", "send_letter", "matter-1/letter.txt", payload_sha256, submitted_by="agent-1")
gate.transition("R-1", "approve", actor="human.reviewer")
print(redact_text("Email jane@example.com")["redacted"])
print(audit.verify())
```

## Safety model

Read-only by default, explicit approval before writes, audit logs for tool calls
and generated outputs, and clear boundaries for privileged/confidential/personal
data. See [SAFETY.md](SAFETY.md) for the full model and how each requirement maps
to code.

## Scope and limitations

- Redaction rules are regex heuristics plus Luhn (cards) and mod-97 (IBAN)
  checks. They cover common UK formats and token shapes; they can miss unusual
  formats and can false-positive on look-alike numbers (for example phone-like
  reference numbers with 10-12 digits). Review output before sharing.
- Redaction is not reversible, and placeholders are stable strings, so original
  values cannot be recovered from the redacted text.
- `redact_obj` redacts string values in dicts/lists but leaves object keys.
- The review gate is a local JSON file for a single writer; no locking across
  concurrent processes.
- Audit chain is tamper-evident, not tamper-proof against rewriting the file.
- Example content in tests/evals is illustrative, not legal or compliance
  advice.

## Not legal advice

Outputs are workflow examples, not legal advice. A qualified human reviewer
must verify redaction, approvals, and records before relying on them.

## Development

```bash
ruff check .
pytest
python evals/run_evals.py
```

CI runs the same on Python 3.10-3.13. See [CONTRIBUTING.md](CONTRIBUTING.md),
[ROADMAP.md](ROADMAP.md), [CHANGELOG.md](CHANGELOG.md), [AGENTS.md](AGENTS.md).

## License

MIT - see [LICENSE](LICENSE).
