"""Unit tests for overall risk scoring and tier weights."""

from scanner.risk_analyzer import analyze_overall_risk, get_risk_tier_weight


def test_clean_dataset_scores_zero():
    res = analyze_overall_risk({"total_findings": 0}, [], [], row_count=5, file_type="csv")
    assert res["risk_score"] == 0
    assert res["risk_level"] == "Clean"
    assert get_risk_tier_weight("High") > get_risk_tier_weight("Medium")
