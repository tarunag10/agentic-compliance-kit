"""Tests for PII/secret redaction."""

from __future__ import annotations

from agentic_compliance_kit.redact import RedactionError, redact_obj, redact_text


def test_redacts_email_and_reports_counts():
    result = redact_text("Contact Jane.Doe@Example.com about the matter.")
    assert result["redacted"] == "Contact [EMAIL_REDACTED] about the matter."
    assert result["counts"] == {"EMAIL": 1}
    assert result["total"] == 1
    assert result["labels"] == ["EMAIL"]


def test_redacts_uk_identifiers():
    text = (
        "Postcode SW1A 1AA, phone 020 7946 0958 or +44 20 7946 0958, "
        "NI AB123456C, card 4111 1111 1111 1111, IBAN GB82 WEST 1234 5698 7654 32."
    )
    result = redact_text(text)
    assert result["counts"]["POSTCODE"] == 1
    assert result["counts"]["PHONE"] == 2
    assert result["counts"]["NI_NUMBER"] == 1
    assert result["counts"]["CARD"] == 1
    assert result["counts"]["IBAN"] == 1
    for raw in ("SW1A 1AA", "020 7946 0958", "+44 20 7946 0958", "AB123456C", "4111 1111 1111 1111"):
        assert raw not in result["redacted"]
    assert "GB82 WEST" not in result["redacted"]


def test_card_requires_luhn_checksum():
    result = redact_text("Order 4111 1111 1111 1112 only.")
    assert result["total"] == 0
    assert result["redacted"] == "Order 4111 1111 1111 1112 only."


def test_redacts_tokens():
    text = "Use sk-abcdef1234567890 and Bearer abcdef1234567890xyz in headers."
    result = redact_text(text)
    assert result["counts"] == {"TOKEN": 2}
    assert result["redacted"] == "Use [TOKEN_REDACTED] and [TOKEN_REDACTED] in headers."


def test_plain_text_is_unchanged():
    text = "The parties shall keep information confidential."
    result = redact_text(text)
    assert result["redacted"] == text
    assert result["total"] == 0
    assert result["counts"] == {}


def test_redaction_is_idempotent():
    once = redact_text("Email jane@example.com")["redacted"]
    twice = redact_text(once)["redacted"]
    assert once == twice == "Email [EMAIL_REDACTED]"


def test_default_dates_are_not_phones():
    # Bare dates can look like digit groups; the phone validator needs 10-12 digits.
    result = redact_text("Dated 01 02 2024")
    assert result["counts"] == {}


def test_non_string_raises():
    try:
        redact_text(123)  # type: ignore[arg-type]
    except RedactionError as exc:
        assert "must be a string" in str(exc)
    else:
        raise AssertionError("non-string should raise")


def test_redact_obj_walks_nested_structures():
    payload = {
        "client": {"name": "Jane", "email": "jane@example.com"},
        "notes": ["call 020 7946 0958", {"postcode": "SW1A 1AA"}],
        "count": 2,
    }
    result = redact_obj(payload)
    assert result["total"] == 3
    assert result["value"]["client"]["email"] == "[EMAIL_REDACTED]"
    assert result["value"]["notes"][0] == "call [PHONE_REDACTED]"
    assert result["value"]["notes"][1]["postcode"] == "[POSTCODE_REDACTED]"
    assert result["value"]["count"] == 2
    assert "email" in result["value"]["client"]
