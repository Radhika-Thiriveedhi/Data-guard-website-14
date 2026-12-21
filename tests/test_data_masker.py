"""Unit tests for masking transformations and duplicate fingerprinting."""

from scanner.data_masker import (
    fingerprint_value,
    mask_email,
    mask_id,
    mask_phone,
    mask_secret,
    mask_text_spans,
)


def test_masks_prompt_example_emails_and_phones():
    assert mask_email("ravi@gmail.com") == "r***@gmail.com"
    assert mask_email("priya@gmail.com") == "p****@gmail.com"
    assert mask_phone("9876543210") == "98******10"
    assert mask_phone("9123456780") == "91******80"


def test_redacted_mode_replaces_entire_token():
    assert mask_email("ravi@gmail.com", mode="redacted") == "[REDACTED_EMAIL]"
    assert mask_phone("9876543210", mode="redacted") == "[REDACTED_PHONE]"
    assert mask_id("123-45-6789", mode="redacted") == "[REDACTED_ID]"


def test_masks_secrets_and_inline_spans_preserving_context():
    assert mask_secret("password=Summer2026!") == "password=***********"
    text = "Contact ravi@gmail.com or 9876543210 today"
    spans = [
        {"start": 8, "end": 22, "category": "email", "should_mask": True},
        {"start": 26, "end": 36, "category": "phone", "should_mask": True},
    ]
    assert mask_text_spans(text, spans) == "Contact r***@gmail.com or 98******10 today"


def test_fingerprint_is_deterministic_and_irreversible():
    fp1 = fingerprint_value("Ravi@Gmail.com", pepper="test-pepper")
    fp2 = fingerprint_value("  ravi@gmail.com ", pepper="test-pepper")
    assert fp1 == fp2
    assert "ravi" not in fp1


def test_short_fingerprint_clamping():
    from scanner.data_masker import short_fingerprint
    assert short_fingerprint("abcdef1234567890", 8) == "ABCDEF12"
    assert short_fingerprint("ab", 1) == "AB"
