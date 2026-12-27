"""Deterministic PII and secret redaction helpers.

The bundled rules are pragmatic, documented heuristics for common identifiers
(email, UK postcode, UK phone, UK National Insurance number, payment card via
Luhn, IBAN via mod-97, and common token shapes). They are not exhaustive and
not a compliance determination: review redacted output before sharing it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable

__all__ = [
    "DEFAULT_RULES",
    "RedactionError",
    "Rule",
    "redact_obj",
    "redact_text",
]


class RedactionError(ValueError):
    """Invalid input for redaction."""


@dataclass(frozen=True)
class Rule:
    label: str
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None

    def replace(self, match: re.Match[str]) -> str | None:
        text = match.group(0)
        if self.validator is not None and not self.validator(text):
            return None
        return f"[{self.label}_REDACTED]"


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def _luhn_valid(value: str) -> bool:
    digits = _digits(value)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        number = int(char)
        if index % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


def _iban_valid(value: str) -> bool:
    compact = re.sub(r"\s+", "", value).upper()
    if not 15 <= len(compact) <= 34 or not compact.isalnum():
        return False
    rearranged = compact[4:] + compact[:4]
    try:
        number = int("".join(str(int(char, 36)) for char in rearranged))
    except ValueError:
        return False
    return number % 97 == 1


def _phone_valid(value: str) -> bool:
    digits = _digits(value)
    return 10 <= len(digits) <= 12 and (digits.startswith("0") or digits.startswith("44"))


DEFAULT_RULES: tuple[Rule, ...] = (
    Rule(
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    Rule(
        "IBAN",
        re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b"),
        _iban_valid,
    ),
    Rule(
        "CARD",
        re.compile(r"(?<![\w-])(?:\d[ -]?){12,18}\d(?!\w)"),
        _luhn_valid,
    ),
    Rule(
        "NI_NUMBER",
        re.compile(
            r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        "POSTCODE",
        re.compile(
            r"\b(?:GIR\s?0AA|[A-PR-UWYZ][A-HK-Y]?[0-9][0-9A-HJKSTUW]?\s?[0-9][ABD-HJLNP-UW-Z]{2})\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        "PHONE",
        re.compile(
            r"(?<!\w)(?:\+44\s?\(?0?\)?|0)\s?\d{2,4}[\s-]?\d{3,4}[\s-]?\d{3,4}(?!\w)"
        ),
        _phone_valid,
    ),
    Rule(
        "TOKEN",
        re.compile(
            r"(?:\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{10,}\b|\bBearer\s+[A-Za-z0-9._~+/-]{10,}=*\b)"
        ),
    ),
)


def redact_text(
    text: str, *, rules: Iterable[Rule] | None = None
) -> dict[str, Any]:
    """Redact sensitive spans in ``text`` using placeholder tokens.

    Returns ``{redacted, counts, total, labels}`` where ``counts`` maps rule
    labels to the number of replacements made.
    """
    if not isinstance(text, str):
        raise RedactionError("text must be a string")
    counts: dict[str, int] = {}
    redacted = text
    for rule in tuple(rules) if rules is not None else DEFAULT_RULES:

        def replace(match: re.Match[str], rule: Rule = rule) -> str:
            replacement = rule.replace(match)
            if replacement is None:
                return match.group(0)
            counts[rule.label] = counts.get(rule.label, 0) + 1
            return replacement

        redacted = rule.pattern.sub(replace, redacted)
    return {
        "redacted": redacted,
        "counts": dict(sorted(counts.items())),
        "total": sum(counts.values()),
        "labels": sorted(counts),
    }


def redact_obj(value: Any, *, rules: Iterable[Rule] | None = None) -> dict[str, Any]:
    """Recursively redact strings inside JSON-like data (dict values and lists).

    Object keys are left unchanged so the structure stays addressable.
    """
    total = 0

    def walk(node: Any) -> Any:
        nonlocal total
        if isinstance(node, str):
            result = redact_text(node, rules=rules)
            total += result["total"]
            return result["redacted"]
        if isinstance(node, list):
            return [walk(item) for item in node]
        if isinstance(node, dict):
            return {key: walk(item) for key, item in node.items()}
        return node

    redacted = walk(value)
    return {"value": redacted, "total": total}
