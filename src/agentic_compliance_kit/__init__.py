"""Compliance-oriented building blocks for local AI-agent workflows.

- :class:`~agentic_compliance_kit.audit.AuditLog`: append-only, hash-chained
  JSONL audit log.
- :class:`~agentic_compliance_kit.review.ReviewGate`: human-review gate state
  machine with a four-eyes default and persisted history.
- :mod:`agentic_compliance_kit.redact`: deterministic PII/secret redaction for
  text and JSON-like objects.

Standard library only; no network calls; no LLM calls.
"""

__version__ = "0.1.0"

DISCLAIMER = (
    "Example output for compliance workflows; not legal advice. "
    "A qualified human reviewer must verify results before relying on them."
)

__all__ = ["DISCLAIMER", "__version__"]
