"""Unit tests for scanner rule diagnostics and hit aggregation."""

from scanner.diagnostics import evaluate_rule_efficiency, summarize_builtin_coverage


def test_summarize_builtin_coverage_lists_checksum_rules():
    cov = summarize_builtin_coverage()
    assert cov["builtin_id_rules_count"] >= 8
    assert cov["checksum_backed_rules"] >= 1
    assert set(cov["categories"]) == {"email", "phone", "id", "keyword", "custom"}


def test_evaluate_rule_efficiency_orders_by_frequency():
    findings = [
        {"rule_name": "Standard Email", "category": "email", "confidence": 96},
        {"rule_name": "Standard Email", "category": "email", "confidence": 98},
        {"rule_name": "Payment Card Number", "category": "id", "confidence": 98},
    ]
    rows = evaluate_rule_efficiency(findings)
    assert rows[0]["rule_name"] == "Standard Email"
    assert rows[0]["hits"] == 2
    assert rows[0]["avg_confidence"] == 97.0
