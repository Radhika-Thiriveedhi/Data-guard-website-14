"""Tests for redaction leakage checks and retention mode normalization."""

from scanner.redaction_policy import classify_retention_mode, verify_zero_raw_leakage


def test_verify_zero_raw_leakage_catches_exposed_tokens():
    safe = verify_zero_raw_leakage(["alice@example.com", "9876543210"], "a****@example.com 98******10")
    assert safe == {"passed": True, "leaked_count": 0}

    leaked = verify_zero_raw_leakage(["alice@example.com"], "row contains alice@example.com")
    assert leaked == {"passed": False, "leaked_count": 1}


def test_classify_retention_mode_defaults_to_immediate_purge():
    assert classify_retention_mode("stage_15m")["retention_minutes"] == 15
    assert classify_retention_mode("unknown")["purge_immediately"] is True
