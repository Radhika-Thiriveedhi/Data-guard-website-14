"""Integration tests for custom detection rule routes and regex dry-run API."""

import re
from app import create_app
from config import TestConfig


def _rules_client(tmp_path, tag: str = "a"):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / f"instance_{tag}"
        DATABASE_PATH = INSTANCE_DIR / f"rules_{tag}.db"
        UPLOAD_FOLDER = tmp_path / f"uploads_{tag}"
        REPORT_FOLDER = tmp_path / f"reports_{tag}"
    return create_app(Cfg).test_client()


def test_create_toggle_dry_run_and_delete_custom_rule(tmp_path):
    client = _rules_client(tmp_path, "crud")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    initial_count = len(client.get("/api/rules").get_json()["rules"])
    client.post("/rules/create", data={"csrf_token": tok, "name": "Badge", "pattern": r"\bBDG-\d{4}\b", "risk_level": "Medium"}, follow_redirects=True)
    rules = client.get("/api/rules").get_json()["rules"]
    assert len(rules) == initial_count + 1
    created = next(r for r in rules if r["name"] == "Badge")
    rid = created["id"]
    assert client.post(f"/rules/{rid}/toggle", data={"csrf_token": tok}, follow_redirects=True).status_code == 200
    assert client.post(f"/rules/{rid}/delete", data={"csrf_token": tok}, follow_redirects=True).status_code == 200


def test_dry_run_api_returns_matches(tmp_path):
    client = _rules_client(tmp_path, "dryrun")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    resp = client.post("/api/test-rule", headers={"X-CSRFToken": tok}, json={"pattern": r"\bPRJ-\d{3}\b", "sample_text": "Assigned PRJ-104 and PRJ-209."})
    assert resp.status_code == 200
    assert resp.get_json()["count"] == 2


def test_dry_run_api_rejects_without_csrf(tmp_path):
    client = _rules_client(tmp_path, "nocsrf")
    resp = client.post("/api/test-rule", json={"pattern": r"\d+", "sample_text": "123"})
    assert resp.status_code == 403


def test_dry_run_api_invalid_regex_400(tmp_path):
    client = _rules_client(tmp_path, "badregex")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    resp = client.post("/api/test-rule", headers={"X-CSRFToken": tok}, json={"pattern": "[broken", "sample_text": "abc"})
    assert resp.status_code == 400
    assert resp.get_json()["ok"] is False
