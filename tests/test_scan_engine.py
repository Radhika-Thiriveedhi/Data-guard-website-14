"""Integration tests for the full DataGuard scan engine."""

from pathlib import Path

from scanner.scan_engine import run_scan


def test_scan_engine_matches_example_customer_csv(tmp_path: Path):
    csv_file = tmp_path / "customers.csv"
    csv_file.write_text(
        "Name,Email,Phone\n"
        "Ravi,ravi@gmail.com,9876543210\n"
        "Priya,priya@gmail.com,9123456780\n",
        encoding="utf-8",
    )

    result = run_scan(csv_file, original_filename="customers.csv")
    assert result["counts"]["email"] == 2
    assert result["counts"]["phone"] == 2
    assert result["sensitive_columns_count"] == 2
    assert result["risk_level"] == "High"

    rows = result["masked_preview"]["rows"]
    assert rows[0]["cells"]["Email"] == "r***@gmail.com"
    assert rows[0]["cells"]["Phone"] == "98******10"
    assert rows[1]["cells"]["Email"] == "p****@gmail.com"
    assert rows[1]["cells"]["Phone"] == "91******80"

    # Verify zero raw sensitive values appear anywhere in findings or masked preview
    serialized = str(result["findings"]) + str(result["masked_preview"])
    assert "ravi@gmail.com" not in serialized
    assert "priya@gmail.com" not in serialized
    assert "9876543210" not in serialized
    assert "9123456780" not in serialized


def test_scan_engine_txt_duplicate_and_custom_rule(tmp_path: Path):
    txt_file = tmp_path / "notes.txt"
    txt_file.write_text(
        "Line 1: owner ravi@gmail.com EMP-10241\n"
        "Line 2: backup ravi@gmail.com password=MyPass99\n"
        "Line 3: clean public summary line\n",
        encoding="utf-8",
    )
    custom_rules = [
        {"id": 1, "name": "Employee Code", "pattern": r"\bEMP-\d{5}\b", "risk_level": "Medium", "is_active": 1}
    ]
    result = run_scan(txt_file, original_filename="notes.txt", custom_rules=custom_rules)
    assert result["file_type"] == "txt"
    assert result["counts"]["email"] == 2
    assert result["counts"]["duplicates"] == 1
    assert result["counts"]["custom"] == 1
    assert result["counts"]["keyword"] == 1
    assert "password=********" in result["masked_preview"]["rows"][1]["cells"]["Content"]
