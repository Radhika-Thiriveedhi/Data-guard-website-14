"""Query filter integration tests for /api/scans and findings endpoints."""

import io
import re
from app import create_app
from config import TestConfig


def test_api_scans_type_and_search_filters(tmp_path):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / "inst"
        DATABASE_PATH = INSTANCE_DIR / "flt.db"
        UPLOAD_FOLDER = tmp_path / "up"
        REPORT_FOLDER = tmp_path / "rep"
    client = create_app(Cfg).test_client()
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"A\nsafe\n"), "clean_alpha.csv")}, content_type="multipart/form-data")
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"alice@example.com\n"), "beta_notes.txt")}, content_type="multipart/form-data")
    assert client.get("/api/scans?type=txt").get_json()["count"] == 1
    assert client.get("/api/scans?q=clean_alpha").get_json()["count"] == 1


def test_api_diagnostics_exposes_id_rules(tmp_path):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / "inst2"
        DATABASE_PATH = INSTANCE_DIR / "flt2.db"
        UPLOAD_FOLDER = tmp_path / "up2"
        REPORT_FOLDER = tmp_path / "rep2"
    data = create_app(Cfg).test_client().get("/api/diagnostics").get_json()
    assert data["ok"] is True
    assert data["coverage"]["builtin_id_rules_count"] >= 8
