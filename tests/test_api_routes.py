"""Integration tests for DataGuard read-only JSON API routes."""

import io
import re

from app import create_app
from config import TestConfig


def _make_client(tmp_path):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / "instance"
        DATABASE_PATH = INSTANCE_DIR / "api.db"
        UPLOAD_FOLDER = tmp_path / "uploads"
        REPORT_FOLDER = tmp_path / "reports"
    return create_app(Cfg).test_client()


def test_health_and_overview_api_endpoints(tmp_path):
    client = _make_client(tmp_path)
    for route in ("/api/health", "/api/metrics/overview", "/api/scans", "/api/rules", "/api/diagnostics"):
        resp = client.get(route)
        assert resp.status_code == 200
        assert resp.get_json()["ok"] is True


def test_missing_scan_api_returns_404(tmp_path):
    client = _make_client(tmp_path)
    for route in ("/api/scans/4242", "/api/scans/4242/findings", "/api/scans/4242/columns"):
        resp = client.get(route)
        assert resp.status_code == 404
        assert resp.get_json()["ok"] is False


def test_api_inspects_completed_scan(tmp_path):
    client = _make_client(tmp_path)
    page = client.get("/upload").data
    token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', page).group(1).decode()
    resp = client.post(
        "/upload",
        data={"csrf_token": token, "file": (io.BytesIO(b"Name,Email\nSam,sam@example.com\n"), "lead.csv")},
        content_type="multipart/form-data",
    )
    assert resp.status_code in (302, 303)
    scans = client.get("/api/scans").get_json()["scans"]
    sid = scans[0]["id"]
    assert client.get(f"/api/scans/{sid}").get_json()["scan"]["total_findings"] == 1
    assert client.get(f"/api/scans/{sid}/findings").get_json()["count"] == 1


def test_api_columns_endpoint_returns_list(tmp_path):
    client = _make_client(tmp_path)
    page = client.get("/upload").data
    token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', page).group(1).decode()
    client.post(
        "/upload",
        data={"csrf_token": token, "file": (io.BytesIO(b"Owner,Phone\nMia,9811223344\n"), "phones.csv")},
        content_type="multipart/form-data",
    )
    sid = client.get("/api/scans").get_json()["scans"][0]["id"]
    cols = client.get(f"/api/scans/{sid}/columns").get_json()["columns"]
    assert any(c["column_name"] == "Phone" and c["findings_count"] >= 1 for c in cols)


def test_api_responses_carry_hardened_headers(tmp_path):
    client = _make_client(tmp_path)
    resp = client.get("/api/health")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
