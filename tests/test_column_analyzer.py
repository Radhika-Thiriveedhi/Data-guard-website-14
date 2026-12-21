"""Unit tests for column sensitivity scoring and multi-type flags."""

from scanner.column_analyzer import analyze_columns


def test_column_analyzer_scores_sensitive_vs_clean_headers():
    findings = [
        {"column_name": "Email", "category": "email", "risk_level": "High", "row_number": 1},
        {"column_name": "Email", "category": "phone", "risk_level": "Medium", "row_number": 2},
    ]
    profiles = analyze_columns(["Name", "Email"], findings, total_rows=2, file_type="csv")
    by_col = {p["column_name"]: p for p in profiles}
    assert by_col["Email"]["is_sensitive"] is True
    assert by_col["Email"]["is_multi_type"] is True
    assert by_col["Name"]["findings_count"] == 0


def test_column_analyzer_txt_stream():
    profiles = analyze_columns(["Content"], [{"column_name": "Content", "category": "id", "risk_level": "High", "row_number": 1}], total_rows=3, file_type="txt")
    assert len(profiles) == 1
    assert profiles[0]["is_sensitive"] is True


def test_column_analyzer_ranks_higher_hits_first():
    findings = [
        {"column_name": "Notes", "category": "keyword", "risk_level": "Medium", "row_number": 1},
        {"column_name": "Token", "category": "id", "risk_level": "High", "row_number": 1},
        {"column_name": "Token", "category": "id", "risk_level": "High", "row_number": 2},
    ]
    ranked = {p["column_name"]: p for p in analyze_columns(["Notes", "Token"], findings, total_rows=2, file_type="csv")}
    assert ranked["Token"]["risk_score"] > ranked["Notes"]["risk_score"]


def test_column_analyzer_handles_empty_findings():
    ranked = analyze_columns(["ColA", "ColB"], [], total_rows=0, file_type="csv")
    assert all(not r["is_sensitive"] for r in ranked)
