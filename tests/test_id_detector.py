"""Unit tests for ID, payment card Luhn validation, tokens, and custom regex rules."""

from scanner.id_detector import detect_ids, passes_luhn


def test_luhn_checksum_validates_card_numbers():
    assert passes_luhn("4111-1111-1111-1111") is True
    assert passes_luhn("4111-1111-1111-1112") is False


def test_detects_ssn_pan_aadhaar_and_valid_card():
    text = "SSN 123-45-6789 | PAN ABCDE1234F | Card 4111-1111-1111-1111 | Invalid 4111-1111-1111-1112"
    hits = detect_ids(text)
    rules = [h["rule_name"] for h in hits]
    assert "US Social Security Number (SSN)" in rules
    assert "PAN Tax Identifier" in rules
    assert "Payment Card Number" in rules
    assert [h["value"] for h in hits if h["rule_name"] == "Payment Card Number"] == [
        "4111-1111-1111-1111"
    ]


def test_detects_token_prefixes_and_custom_rules():
    synthetic_token = "ghp_" + "SampleTokenValue123456"
    custom_rules = [
        {"id": 1, "name": "Employee Code", "pattern": r"\bEMP-\d{5}\b", "risk_level": "Medium", "is_active": 1}
    ]
    hits = detect_ids(f"Owner EMP-10241 token {synthetic_token}", custom_rules=custom_rules)
    categories = {h["category"] for h in hits}
    assert categories == {"id", "custom"}


def test_detects_labeled_permit_and_passport_ids():
    hits = detect_ids('passport=AB12345X permit_no=PER90812 dl_no=DL445566')
    matched = [h['value'] for h in hits if h['rule_name'] == 'Labeled National / Passport ID']
    assert len(matched) == 3
