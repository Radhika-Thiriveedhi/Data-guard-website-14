"""Unit tests for Jinja presentation helpers and PDF generation."""

from utils.helpers import format_timestamp, risk_badge_class


def test_risk_badge_and_timestamp_filters():
    assert risk_badge_class("High") == "dg-badge-high"
    assert risk_badge_class("Clean") == "dg-badge-low"
    assert "2026" in format_timestamp("2026-12-21T10:00:00+00:00")


def test_generate_pdf_report_outputs_pdf(tmp_path):
    from utils.helpers import generate_pdf_report
    out = tmp_path / "audit.pdf"
    sample_scan = {
        "scan_uid": "DG-TEST-01", "original_filename": "demo.csv", "file_type": "csv",
        "file_size_bytes": 128, "row_count": 2, "column_count": 2, "total_findings": 1,
        "sensitive_columns_count": 1, "risk_score": 45, "risk_level": "Medium",
        "mask_mode": "partial", "retention_policy": "delete_immediately", "upload_purged": 1,
        "created_at": "2026-12-21T10:00:00+00:00", "column_profiles": [], "findings": [],
        "summary": {"counts": {"email": 1, "phone": 0, "id": 0, "keyword": 0, "custom": 0, "duplicates": 0}, "recommendations": ["Review emails."]},
    }
    generate_pdf_report(sample_scan, out)
    assert out.read_bytes().startswith(b"%PDF-")


def test_format_byte_size_units():
    from utils.helpers import format_byte_size
    assert format_byte_size(512) == "512 B"
    assert format_byte_size(2048) == "2.0 KB"
    assert format_byte_size(1048576) == "1.00 MB"
