# Roadmap

`agentic-compliance-kit` is a small, local-first starter kit. The goal is a useful MVP that a
legal technologist or developer can run offline and adapt, not a full product.

## MVP (0.1.x) - shipped

- Append-only, hash-chained JSONL `AuditLog` with `record`, `entries`, `verify`.
- Persisted `ReviewGate` state machine (`pending`, `changes_requested`, `approved`, `rejected`, `cancelled`) with required reasons and four-eyes approval.
- Deterministic PII/secret redaction for text and nested JSON-like data (email, UK postcode/phone/NI, cards via Luhn, IBAN via mod-97, tokens).
- CLI: `redact`, `audit record|verify`, `review submit|transition|status`.

See the README for usage and SAFETY.md for the safety model.

## Next (0.2.x)

- More example fixtures demonstrating edge cases, kept clearly labelled as
  examples rather than legal content.
- Schema export so the same specs can be served by an MCP server without
  duplicating definitions.
- Optional markdown report renderer alongside the JSON output (stdlib only).
- Broader invalid-input tests and property-style checks over offsets and
  hashing.

## Later (exploratory)

- Adapters for common document formats (plain text first; no binary parsing
  without tests).
- Pluggable redaction rules and jurisdiction-specific checklists, each with
  citations.
- A tiny stdio MCP server example built on the same registry (no new runtime
  dependencies).

## Non-goals

- Giving legal advice or asserting compliance.
- Network calls, databases, hosted services, or LLM calls at runtime.
- Replacing a document management system, e-discovery tool, or matter system.

## Contributing

Pick a small item, open an issue with a minimal example, and follow
CONTRIBUTING.md. PRs should include tests and (where relevant) eval cases.
