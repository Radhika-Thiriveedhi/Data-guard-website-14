"""Unit and API tests for exposure density and category analytics."""

import io
import re
from app import create_app
from config import TestConfig
from scanner.exposure_analytics import (
    calculate_duplicate_recurrence,
    classify_workspace_alert_band,
    compute_category_breakdown,
    compute_row_exposure_density,
    rank_exposure_hotspots,
)


def test_category_breakdown_shares_sum_cleanly():
    rows = compute_category_breakdown({"email": 3, "phone": 1, "id": 0, "keyword": 0, "custom": 0})
    assert rows[0]["category"] == "email"
    assert rows[0]["share_pct"] == 75.0
    assert rows[1]["share_pct"] == 25.0


def test_row_exposure_density_and_alert_bands():
    assert compute_row_exposure_density(0, 10)["band"] == "None"
    assert compute_row_exposure_density(12, 10)["band"] == "Critical"
    assert classify_workspace_alert_band(60.0) == "Action-Required"
    assert classify_workspace_alert_band(20.0) == "Watch"
    assert classify_workspace_alert_band(5.0) == "Clear"


def test_hotspot_ranking_and_recurrence():
    hotspots = rank_exposure_hotspots(
        [
            {"column_name": "Notes", "total_hits": 2, "sensitivity_score": 40, "is_sensitive": True},
            {"column_name": "Email", "total_hits": 5, "sensitivity_score": 90, "is_sensitive": True},
        ],
        limit=1,
    )
    assert len(hotspots) == 1
    assert hotspots[0]["column_name"] == "Email"
    assert calculate_duplicate_recurrence(2, 4)["recurrence_pct"] == 50.0


def test_exposure_api_endpoints(tmp_path):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / "inst"
        DATABASE_PATH = INSTANCE_DIR / "exp.db"
        UPLOAD_FOLDER = tmp_path / "up"
        REPORT_FOLDER = tmp_path / "rep"
    client = create_app(Cfg).test_client()
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"Name,Email\nA,a@b.com\n"), "e.csv")}, content_type="multipart/form-data")
    ws = client.get("/api/analytics/exposure").get_json()
    assert ws["ok"] is True
    assert ws["exposure"]["total_scans"] == 1
    sid = client.get("/api/scans").get_json()["scans"][0]["id"]
    scan_exp = client.get(f"/api/scans/{sid}/exposure").get_json()
    assert scan_exp["ok"] is True
    assert scan_exp["exposure"]["density"]["findings"] == 1


def test_missing_scan_exposure_returns_404(tmp_path):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / "inst2"
        DATABASE_PATH = INSTANCE_DIR / "exp2.db"
        UPLOAD_FOLDER = tmp_path / "up2"
        REPORT_FOLDER = tmp_path / "rep2"
    resp = create_app(Cfg).test_client().get("/api/scans/8888/exposure")
    assert resp.status_code == 404


def test_empty_workspace_exposure_safe_zeros():
    from scanner.exposure_analytics import summarize_workspace_exposure
    res = summarize_workspace_exposure({"total_scans": 0, "total_findings": 0, "category_totals": {}})
    assert res["high_risk_rate_pct"] == 0.0
    assert res["alert_band"] == "Clear"
    assert all(row["share_pct"] == 0.0 for row in res["category_breakdown"])


def test_single_clean_scan_exposure():
    from scanner.exposure_analytics import summarize_scan_exposure
    res = summarize_scan_exposure({"scan_uid": "DG-CLEAN", "total_findings": 0, "row_count": 20, "column_profiles": []})
    assert res["density"]["band"] == "None"
    assert res["hotspots"] == []


def test_summarize_multi_type_columns_sorted():
    from scanner.exposure_analytics import summarize_multi_type_columns
    cols = [
        {"column_name": "Notes", "is_multi_type": True},
        {"column_name": "Contact", "is_multi_type": True},
        {"column_name": "Email", "is_multi_type": False},
    ]
    assert summarize_multi_type_columns(cols) == ["Contact", "Notes"]


def test_exposure_api_carries_security_headers(tmp_path):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / "inst3"
        DATABASE_PATH = INSTANCE_DIR / "exp3.db"
        UPLOAD_FOLDER = tmp_path / "up3"
        REPORT_FOLDER = tmp_path / "rep3"
    resp = create_app(Cfg).test_client().get("/api/analytics/exposure")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
