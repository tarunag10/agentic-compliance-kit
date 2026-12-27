# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |

## Reporting a vulnerability

Report privately through GitHub Security Advisories at
<https://github.com/tarunag10/agentic-compliance-kit/security/advisories/new>, or open an issue
if the report contains no sensitive detail. Please include a minimal
reproduction, affected version, and expected/actual behaviour. Do not include
real client documents, privileged material, or personal data.

## Scope

This repository is a local, stdlib-only Python toolkit.

- Path handling and sandboxing: every file path is resolved locally; the
  optional `--root` sandbox rejects paths that escape the allowed directory.
- Audit integrity: hash-chained JSONL logs detect edits, reordering, and
  truncation of individual entries. Protect the file itself with normal file
  permissions; anyone who can rewrite the whole file can rebuild the chain.
- No network at runtime: nothing in the package makes outbound calls.
- No secrets: the toolkit stores hashes rather than full payloads where
  possible.

## Out of scope

- Legal correctness of any output (this is a starter kit, not legal advice).
- Security of third-party systems or of documents you choose to process.
- Denial of service through very large local files (bounded reads are used,
  but there is no global file-size policy).

## Good practice when reporting

Do not commit real contracts, personal data, tokens, or internal audit logs to
public issues.
