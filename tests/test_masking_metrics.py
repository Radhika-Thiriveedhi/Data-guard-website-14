"""Unit and API tests for column risk and masking completeness analytics."""

import io
import re
from app import create_app
from config import TestConfig
from scanner.masking_metrics import (
    build_remediation_queue,
    compute_masking_completeness,
    evaluate_mask_strength_grade,
    format_column_risk_badge,
    summarize_workspace_masking_posture,
)


def test_masking_completeness_and_grade_scoring():
    empty = compute_masking_completeness([])
    assert empty["completeness_pct"] == 100.0
    partial = compute_masking_completeness(
        [{"masked_value": "r***@b.com", "value_hash": "abc123"}, {"masked_value": "", "value_hash": ""}]
    )
    assert partial["completeness_pct"] == 50.0
    assert evaluate_mask_strength_grade(100.0, 100.0) == "A"
    assert evaluate_mask_strength_grade(60.0, 70.0) == "C"


def test_column_badges_and_remediation_order():
    assert format_column_risk_badge(85)["label"] == "Critical"
    assert format_column_risk_badge(50)["label"] == "Moderate"
    assert format_column_risk_badge(10)["label"] == "Guarded"
    assert format_column_risk_badge(0)["label"] == "Clean"
    q = build_remediation_queue(
        [
            {"column_name": "Notes", "total_hits": 1, "sensitivity_score": 30, "is_sensitive": True},
            {"column_name": "SSN", "total_hits": 4, "sensitivity_score": 95, "is_sensitive": True},
            {"column_name": "City", "total_hits": 0, "sensitivity_score": 0, "is_sensitive": False},
        ]
    )
    assert [row["column_name"] for row in q] == ["SSN", "Notes"]


def test_masking_analytics_api_routes(tmp_path):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / "inst"
        DATABASE_PATH = INSTANCE_DIR / "mask.db"
        UPLOAD_FOLDER = tmp_path / "up"
        REPORT_FOLDER = tmp_path / "rep"
    client = create_app(Cfg).test_client()
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    client.post("/upload", data={"csrf_token": tok, "mask_mode": "redacted", "file": (io.BytesIO(b"Email\nraj@example.com\n"), "m.csv")}, content_type="multipart/form-data")
    ws = client.get("/api/analytics/masking").get_json()
    assert ws["ok"] is True
    assert ws["masking"]["redacted_mode_scans"] == 1
    sid = client.get("/api/scans").get_json()["scans"][0]["id"]
    audit = client.get(f"/api/scans/{sid}/masking-audit").get_json()
    assert audit["ok"] is True
    assert audit["audit"]["completeness"]["completeness_pct"] == 100.0


def test_missing_scan_masking_audit_404(tmp_path):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / "inst2"
        DATABASE_PATH = INSTANCE_DIR / "mask2.db"
        UPLOAD_FOLDER = tmp_path / "up2"
        REPORT_FOLDER = tmp_path / "rep2"
    assert create_app(Cfg).test_client().get("/api/scans/7777/masking-audit").status_code == 404


def test_workspace_purge_rate_calculations():
    assert summarize_workspace_masking_posture([])["purge_rate_pct"] == 100.0
    mixed = summarize_workspace_masking_posture(
        [{"upload_purged": 1, "mask_mode": "partial"}, {"upload_purged": 0, "mask_mode": "redacted"}]
    )
    assert mixed["purged_scans"] == 1
    assert mixed["purge_rate_pct"] == 50.0
    assert mixed["partial_mode_scans"] == 1


def test_grade_b_boundary():
    assert evaluate_mask_strength_grade(90.0, 80.0) == "B"


def test_format_remediation_summary_output():
    from scanner.masking_metrics import format_remediation_summary
    assert format_remediation_summary([]) == "No sensitive columns require remediation."
    msg = format_remediation_summary([{"column_name": "Email", "badge_label": "Critical"}])
    assert "Email (Critical)" in msg


def test_masking_endpoint_headers(tmp_path):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / "inst3"
        DATABASE_PATH = INSTANCE_DIR / "mask3.db"
        UPLOAD_FOLDER = tmp_path / "up3"
        REPORT_FOLDER = tmp_path / "rep3"
    resp = create_app(Cfg).test_client().get("/api/analytics/masking")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"


def test_badge_score_clamping():
    assert format_column_risk_badge(-10)["label"] == "Clean"
    assert format_column_risk_badge(250)["label"] == "Critical"
