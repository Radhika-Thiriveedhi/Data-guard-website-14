"""Unit tests for credential and secret assignment keyword detection."""

from scanner.keyword_detector import detect_keywords


def test_detects_password_and_api_secret_assignments():
    text = "password=SecretValue99 api_key=TokenAlphaBeta12"
    hits = detect_keywords(text)
    assert len(hits) >= 2
    assert all(h["category"] == "keyword" for h in hits)


def test_clean_notes_produce_no_keyword_hits():
    assert detect_keywords("Quarterly team onboarding notes for Q4.") == []
