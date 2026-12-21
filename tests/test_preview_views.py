"""Integration tests for masked preview modes, filtering, and pagination."""

import io
import re
from app import create_app
from config import TestConfig


def _preview_client(tmp_path, tag: str = "a"):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / f"instance_{tag}"
        DATABASE_PATH = INSTANCE_DIR / f"preview_{tag}.db"
        UPLOAD_FOLDER = tmp_path / f"uploads_{tag}"
        REPORT_FOLDER = tmp_path / f"reports_{tag}"
    return create_app(Cfg).test_client()


def test_preview_modes_and_filter_queries(tmp_path):
    client = _preview_client(tmp_path, "modes")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"User,Email\nA,a@example.com\nB,safe\n"), "mix.csv")}, content_type="multipart/form-data")
    sid = client.get("/api/scans").get_json()["scans"][0]["id"]
    for mode in ("masked", "compare", "heatmap", "unknown"):
        assert client.get(f"/preview/{sid}?view={mode}&only_flagged=1&page=bad").status_code == 200


def test_preview_search_query_works(tmp_path):
    client = _preview_client(tmp_path, "search")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"User,Phone\nKiran,9812345678\n"), "dir.csv")}, content_type="multipart/form-data")
    sid = client.get("/api/scans").get_json()["scans"][0]["id"]
    resp = client.get(f"/preview/{sid}?q=98")
    assert resp.status_code == 200
    assert b"98******78" in resp.data
