"""End-to-end workflow verification from CSV upload to exports and cleanup."""

import io
import re
from app import create_app
from config import TestConfig


def _e2e_client(tmp_path, tag: str):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / f"inst_{tag}"
        DATABASE_PATH = INSTANCE_DIR / f"e2e_{tag}.db"
        UPLOAD_FOLDER = tmp_path / f"up_{tag}"
        REPORT_FOLDER = tmp_path / f"rep_{tag}"
    return create_app(Cfg).test_client()


def test_upload_inspect_export_and_delete_lifecycle(tmp_path):
    client = _e2e_client(tmp_path, "life")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    csv_bytes = b"Name,Email,PAN\nKiran,kiran@example.com,ABCDE1234F\n"
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(csv_bytes), "audit.csv")}, content_type="multipart/form-data")
    sid = client.get("/api/scans").get_json()["scans"][0]["id"]
    assert client.get(f"/scan/{sid}").status_code == 200
    assert client.get(f"/scan/{sid}/risk-details?category=email").status_code == 200
    assert client.get(f"/reports/{sid}/masked").data.count(b"kiran@example.com") == 0
    assert client.post(f"/history/{sid}/delete", data={"csrf_token": tok}, follow_redirects=True).status_code == 200


def test_custom_rule_toggle_affects_new_scans(tmp_path):
    client = _e2e_client(tmp_path, "toggle")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    client.post("/rules/create", data={"csrf_token": tok, "name": "Vault", "pattern": r"\bVLT-\d{4}\b", "risk_level": "High"})
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"Ref VLT-8899\n"), "v1.txt")}, content_type="multipart/form-data")
    assert client.get("/api/scans").get_json()["scans"][0]["total_findings"] == 1
    rid = client.get("/api/rules").get_json()["rules"][0]["id"]
    client.post(f"/rules/{rid}/toggle", data={"csrf_token": tok})
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"Ref VLT-8899\n"), "v2.txt")}, content_type="multipart/form-data")
    assert client.get("/api/scans").get_json()["scans"][0]["total_findings"] == 0
