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
