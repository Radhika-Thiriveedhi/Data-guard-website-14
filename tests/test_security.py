"""Unit tests for security headers, safe redirect checks, and config audit."""

import io
import re

import pytest

from app import create_app
from config import TestConfig
from utils.security import audit_environment_config, is_safe_redirect_url


def _sec_client(tmp_path, name: str = "sec"):
    class LocalCfg(TestConfig):
        INSTANCE_DIR = tmp_path / f"instance_{name}"
        DATABASE_PATH = INSTANCE_DIR / f"{name}.db"
        UPLOAD_FOLDER = tmp_path / f"uploads_{name}"
        REPORT_FOLDER = tmp_path / f"reports_{name}"

    return create_app(LocalCfg).test_client(), LocalCfg


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/dashboard", True),
        ("/scan/12?view=masked", True),
        ("//evil.example/steal", False),
        ("https://external.example/phish", False),
        ("/\\bad-path", False),
        ("", False),
    ],
)
def test_is_safe_redirect_url(target, expected):
    assert is_safe_redirect_url(target) is expected


def test_audit_environment_config_flags_weak_secret():
    report = audit_environment_config(
        {
            "SECRET_KEY": "test-secret-key-not-for-production",
            "CSRF_ENABLED": True,
            "TESTING": True,
            "DEBUG": False,
            "MAX_CONTENT_LENGTH": 10 * 1024 * 1024,
        }
    )
    assert report["csrf_enabled"] is True
    assert report["weak_secret_warning"] is True
    assert report["max_content_mb"] == 10.0


def test_security_headers_include_coop(tmp_path):
    client, _cfg = _sec_client(tmp_path, "coop")
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"


def test_default_upload_purges_staging_directory(tmp_path):
    client, cfg = _sec_client(tmp_path, "purge_auto")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    client.post("/upload", data={"csrf_token": tok, "file": (io.BytesIO(b"A,Email\nBob,bob@example.com\n"), "tmp.csv")}, content_type="multipart/form-data")
    assert list(cfg.UPLOAD_FOLDER.glob("*")) == []


def test_manual_purge_staged_upload_route(tmp_path):
    client, cfg = _sec_client(tmp_path, "purge_manual")
    tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
    client.post("/upload", data={"csrf_token": tok, "retention_policy": "stage_15m", "file": (io.BytesIO(b"A,Email\nBob,bob@example.com\n"), "tmp2.csv")}, content_type="multipart/form-data")
    sid = client.get("/api/scans").get_json()["scans"][0]["id"]
    resp = client.post(f"/scan/{sid}/purge-upload", data={"csrf_token": tok}, follow_redirects=True)
    assert resp.status_code == 200
    assert list(cfg.UPLOAD_FOLDER.glob("*")) == []


def test_safe_join_directory_blocks_escape(tmp_path):
    from utils.security import safe_join_directory
    resolved = safe_join_directory(tmp_path, "../escape.txt")
    assert resolved.parent == tmp_path.resolve()
    assert resolved.name == "escape.txt"


def test_safe_join_directory_allows_clean_child(tmp_path):
    from utils.security import safe_join_directory
    resolved = safe_join_directory(tmp_path, "report.pdf")
    assert resolved.parent == tmp_path.resolve()
