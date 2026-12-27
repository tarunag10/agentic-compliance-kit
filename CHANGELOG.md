# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Append-only, hash-chained JSONL `AuditLog` with `record`, `entries`, `verify`.
- Persisted `ReviewGate` state machine (`pending`, `changes_requested`, `approved`, `rejected`, `cancelled`) with required reasons and four-eyes approval.
- Deterministic PII/secret redaction for text and nested JSON-like data (email, UK postcode/phone/NI, cards via Luhn, IBAN via mod-97, tokens).
- CLI: `redact`, `audit record|verify`, `review submit|transition|status`.

### Documentation

- Rewrote README with overview, install, usage, safety model, scope, and
  "not legal advice" notice.
- Added SAFETY.md, ROADMAP.md, CONTRIBUTING.md, SECURITY.md,
  CODE_OF_CONDUCT.md, AGENTS.md.
- Added issue templates, PR template, Dependabot config, and CI
  (Python 3.10-3.13 with ruff, pytest, and evals).

### Tests

- `pytest` suite covering happy paths, invalid input, and safety behaviour.
- Deterministic eval cases under `evals/` with a runner (no network, no LLM).
