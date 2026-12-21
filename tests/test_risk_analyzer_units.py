"""Unit tests for overall risk scoring and tier weights."""

from scanner.risk_analyzer import analyze_overall_risk, get_risk_tier_weight


def test_clean_dataset_scores_zero():
    res = analyze_overall_risk({"total_findings": 0}, [], [], row_count=5, file_type="csv")
    assert res["risk_score"] == 0
    assert res["risk_level"] == "Clean"
    assert get_risk_tier_weight("High") > get_risk_tier_weight("Medium")


def test_multi_category_compounding_triggers_high():
    counts = {"total_findings": 4, "email": 2, "phone": 2, "id": 0, "keyword": 0, "custom": 0, "duplicates": 1}
    findings = [
        {"row_number": 1, "risk_level": "High"},
        {"row_number": 2, "risk_level": "High"},
        {"row_number": 3, "risk_level": "Medium"},
    ]
    cols = [{"column_name": "Contact", "is_sensitive": True, "is_multi_type": True}]
    res = analyze_overall_risk(counts, findings, cols, row_count=4, file_type="csv")
    assert res["risk_level"] == "High"
    assert res["risk_score"] >= 60


def test_affected_rows_pct_capped_and_accurate():
    counts = {"total_findings": 1, "email": 1, "phone": 0, "id": 0, "keyword": 0, "custom": 0, "duplicates": 0}
    res = analyze_overall_risk(counts, [{"row_number": 1, "risk_level": "Medium"}], [], row_count=10, file_type="csv")
    assert res["affected_rows_pct"] == 10.0
    assert res["risk_score"] >= 5
