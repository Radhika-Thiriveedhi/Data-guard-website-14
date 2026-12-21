"""Parametrized masking verification across partial and redacted modes."""

import pytest
from scanner.data_masker import mask_email, mask_id, mask_phone


@pytest.mark.parametrize(
    ("fn", "raw", "expected_leak"),
    [
        (mask_email, "ananya@domain.org", "ananya"),
        (mask_phone, "9876501234", "7650"),
        (mask_id, "123-45-6789", "123-45"),
    ],
)
def test_partial_masking_hides_inner_tokens(fn, raw, expected_leak):
    masked = fn(raw, mode="partial")
    assert expected_leak not in masked
    assert "*" in masked


def test_redacted_mode_outputs_canonical_tokens():
    assert mask_email("a@b.com", mode="redacted") == "[REDACTED_EMAIL]"
    assert mask_phone("9876543210", mode="redacted") == "[REDACTED_PHONE]"
    assert mask_id("ABCDE1234F", mode="redacted") == "[REDACTED_ID]"
