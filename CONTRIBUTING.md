# Contributing

Thanks for helping improve `agentic-compliance-kit`. Open-source toolkit for compliance-oriented AI agents, audit logs, and human review flows.

## Development setup

Requires Python 3.10 or newer. Runtime code must use the standard library only.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

Or with uv:

```bash
uv venv && uv pip install -e ".[dev]"
```

## Checks

```bash
ruff check .
pytest
python evals/run_evals.py
```

All three run in CI on Python 3.10-3.13.

## Design rules

- Read-only and local-first by default. Any write action must be explicit and
  recorded.
- No new runtime dependencies, no network calls, no hidden state.
- Outputs are JSON-serialisable and include the "not legal advice" notice where
  they look like advice.
- Keep changes focused. Add tests for the happy path, invalid input, and the
  safety behaviour you touched.
- Add or update deterministic eval cases under `evals/cases/` when the public
  contract changes.
- Update `README.md`, `SAFETY.md`, and `CHANGELOG.md` in the same PR when
  behaviour or defaults change.

## Issues

Small, specific issues are welcome. Use the issue templates and include a
minimal non-confidential example. Broad "rewrite everything with AI" PRs are
hard to review; prefer one behaviour per PR.

## License

By contributing you agree your work is licensed under the MIT License.
