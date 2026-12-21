"""Threshold calibration tests for analyze_overall_risk."""

from scanner.risk_analyzer import analyze_overall_risk


def test_low_vs_medium_vs_high_boundaries():
    low = analyze_overall_risk({"total_findings": 1, "email": 0, "phone": 0, "id": 0, "keyword": 0, "custom": 1, "duplicates": 0}, [{"row_number": 1, "risk_level": "Low"}], [], row_count=50, file_type="csv")
    assert low["risk_level"] == "Low"
    high = analyze_overall_risk({"total_findings": 4, "email": 4, "phone": 0, "id": 0, "keyword": 0, "custom": 0, "duplicates": 0}, [{"row_number": i, "risk_level": "High"} for i in range(1, 5)], [], row_count=10, file_type="csv")
    assert high["risk_level"] == "High"


def test_clean_txt_produces_recommendations():
    clean = analyze_overall_risk({"total_findings": 0}, [], [], row_count=3, file_type="txt")
    assert clean["risk_level"] == "Clean"
    assert len(clean["recommendations"]) >= 1
