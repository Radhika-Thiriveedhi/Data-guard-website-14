"""Integration tests for history listing, comparison, and record deletion."""

import io
import re
from app import create_app
from config import TestConfig


def _history_client(tmp_path, tag: str = "a"):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / f"instance_{tag}"
        DATABASE_PATH = INSTANCE_DIR / f"hist_{tag}.db"
        UPLOAD_FOLDER = tmp_path / f"uploads_{tag}"
        REPORT_FOLDER = tmp_path / f"reports_{tag}"
    return create_app(Cfg).test_client()


def test_history_compare_pair_and_delete(tmp_path):
    client = _history_client(tmp_path, "compare")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    for name in ("first.csv", "second.csv"):
        client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"Name,Email\nX,x@example.com\n"), name)}, content_type="multipart/form-data")
    scans = client.get("/api/scans").get_json()["scans"]
    resp = client.get(f"/history?compare_a={scans[0]['id']}&compare_b={scans[1]['id']}")
    assert resp.status_code == 200


def test_history_clear_removes_records(tmp_path):
    client = _history_client(tmp_path, "clear")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"A\nsafe\n"), "clean.csv")}, content_type="multipart/form-data")
    resp = client.post("/history/clear", data={"csrf_token": tok}, follow_redirects=True)
    assert resp.status_code == 200
    assert client.get("/api/scans").get_json()["count"] == 0
