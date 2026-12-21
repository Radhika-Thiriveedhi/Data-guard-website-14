"""HTTP route, upload validation, security, and report export tests."""

import io
import re
from pathlib import Path

import pytest

from app import create_app
from config import TestConfig


def _extract_csrf(html_bytes: bytes) -> str:
    match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    assert match is not None, "CSRF token input not found in form HTML"
    return match.group(1).decode("utf-8")


@pytest.fixture()
def client(tmp_path: Path):
    class IsolatedTestConfig(TestConfig):
        INSTANCE_DIR = tmp_path / "instance"
        DATABASE_PATH = INSTANCE_DIR / "test_dataguard.db"
        UPLOAD_FOLDER = tmp_path / "uploads"
        REPORT_FOLDER = tmp_path / "generated_reports"

    app = create_app(IsolatedTestConfig)
    with app.test_client() as test_client:
        yield test_client, IsolatedTestConfig


def test_core_pages_render_and_contain_security_headers(client):
    test_client, _cfg = client
    for path in ("/", "/dashboard", "/upload", "/history", "/reports"):
        resp = test_client.get(path)
        assert resp.status_code == 200
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"


def test_rejects_post_without_csrf_token(client):
    test_client, _cfg = client
    resp = test_client.post(
        "/upload",
        data={"file": (io.BytesIO(b"a,b\n1,2\n"), "safe.csv")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 403


def test_upload_csv_scans_purges_temp_file_and_exports_reports(client):
    test_client, cfg = client
    upload_page = test_client.get("/upload")
    token = _extract_csrf(upload_page.data)

    csv_payload = (
        b"Name,Email,Phone\n"
        b"Ravi,ravi@gmail.com,9876543210\n"
        b"Priya,priya@gmail.com,9123456780\n"
    )
    resp = test_client.post(
        "/upload",
        data={
            "csrf_token": token,
            "settings_submitted": "1",
            "detect_emails": "on",
            "detect_phones": "on",
            "detect_ids": "on",
            "detect_keywords": "on",
            "detect_custom": "on",
            "mask_mode": "partial",
            "retention_policy": "delete_immediately",
            "file": (io.BytesIO(csv_payload), "team_contacts.csv"),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert "/scan/" in resp.headers["Location"]

    # Temporary upload directory must be empty after immediate purge
    leftover = [p for p in cfg.UPLOAD_FOLDER.iterdir() if p.name != ".gitkeep"]
    assert leftover == []

    scan_url = resp.headers["Location"]
    scan_id = int(scan_url.rstrip("/").split("/")[-1])

    results_resp = test_client.get(scan_url)
    assert results_resp.status_code == 200
    assert b"team_contacts.csv" in results_resp.data
    assert b"ravi@gmail.com" not in results_resp.data
    assert b"9876543210" not in results_resp.data

    preview_resp = test_client.get(f"/preview/{scan_id}")
    assert preview_resp.status_code == 200
    assert b"r***@gmail.com" in preview_resp.data
    assert b"98******10" in preview_resp.data
    assert b"ravi@gmail.com" not in preview_resp.data

    masked_csv = test_client.get(f"/reports/{scan_id}/masked")
    assert masked_csv.status_code == 200
    assert b"r***@gmail.com" in masked_csv.data
    assert b"ravi@gmail.com" not in masked_csv.data

    pdf_resp = test_client.get(f"/reports/{scan_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF-")


def test_rejects_invalid_extension_and_binary_file(client):
    test_client, _cfg = client
    token = _extract_csrf(test_client.get("/upload").data)

    bad_ext = test_client.post(
        "/upload",
        data={"csrf_token": token, "file": (io.BytesIO(b"hello"), "script.py")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"Unsupported file extension" in bad_ext.data

    binary_disguise = test_client.post(
        "/upload",
        data={"csrf_token": token, "file": (io.BytesIO(b"%PDF-1.4\x00binary"), "fake.csv")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"Binary or archive content detected" in binary_disguise.data


def test_404_page_for_unknown_scan(client):
    test_client, _cfg = client
    resp = test_client.get("/scan/999999")
    assert resp.status_code == 404
    assert b"not found" in resp.data.lower()


def test_sample_scan_custom_rule_and_history_lifecycle(client):
    test_client, _cfg = client
    upload_html = test_client.get("/upload").data
    token = _extract_csrf(upload_html)

    # Dry-run test custom regex API
    dry_run = test_client.post(
        "/api/test-rule",
        json={"pattern": r"\bPAY-\d{5}\b", "sample_text": "Account PAY-50421 assigned"},
        headers={"X-CSRFToken": token},
    )
    assert dry_run.status_code == 200
    assert dry_run.get_json()["matches"] == ["PAY-50421"]

    # Create custom rule
    create_rule = test_client.post(
        "/rules/create",
        data={
            "csrf_token": token,
            "name": "Payroll Reference",
            "pattern": r"\bPAY-\d{5}\b",
            "risk_level": "High",
            "description": "Payroll ID check",
        },
        follow_redirects=True,
    )
    assert b"Payroll Reference" in create_rule.data

    # Run bundled sample_customers.csv scan
    sample_resp = test_client.post(
        "/upload/sample/sample_customers.csv",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert sample_resp.status_code == 302
    scan_id = int(sample_resp.headers["Location"].rstrip("/").split("/")[-1])

    # Check risk details, compare preview, heatmap preview, JSON export
    assert test_client.get(f"/scan/{scan_id}/risk-details?category=email").status_code == 200
    assert test_client.get(f"/preview/{scan_id}?view=compare").status_code == 200
    assert test_client.get(f"/preview/{scan_id}?view=heatmap").status_code == 200

    json_resp = test_client.get(f"/reports/{scan_id}/json")
    assert json_resp.status_code == 200
    json_data = json_resp.get_json()
    assert json_data["original_filename"] == "sample_customers.csv"
    assert "ravi@gmail.com" not in json_resp.data.decode("utf-8")

    # History page & deletion
    hist_resp = test_client.get("/history?q=sample_customers")
    assert b"sample_customers.csv" in hist_resp.data

    del_resp = test_client.post(
        f"/history/{scan_id}/delete",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert b"removed from history" in del_resp.data



def test_missing_scan_routes_return_404(client):
    test_client, _cfg = client
    for route in ("/scan/99999", "/scan/99999/risk-details", "/preview/99999", "/reports/99999/pdf", "/reports/99999/masked", "/reports/99999/json"):
        assert test_client.get(route).status_code == 404


def test_rejects_unsupported_extension_cleanly(client):
    test_client, _cfg = client
    token = _extract_csrf(test_client.get("/upload").data)
    resp = test_client.post(
        "/upload",
        data={"csrf_token": token, "file": (io.BytesIO(b"hello"), "archive.zip")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"Unsupported file extension" in resp.data


def test_json_summary_download_contains_masked_values(client):
    test_client, _cfg = client
    token = _extract_csrf(test_client.get("/upload").data)
    test_client.post(
        "/upload",
        data={"csrf_token": token, "file": (io.BytesIO(b"Name,Email\nNeha,neha@example.com\n"), "contacts.csv")},
        content_type="multipart/form-data",
    )
    scan_id = test_client.get("/api/scans").get_json()["scans"][0]["id"]
    js = test_client.get(f"/reports/{scan_id}/json")
    assert js.status_code == 200
    assert b"neha@example.com" not in js.data


def test_txt_upload_export_strips_raw_secret(client):
    test_client, _cfg = client
    token = _extract_csrf(test_client.get("/upload").data)
    test_client.post(
        "/upload",
        data={"csrf_token": token, "file": (io.BytesIO(b"password=SuperSecret99\n"), "notes.txt")},
        content_type="multipart/form-data",
    )
    scan_id = test_client.get("/api/scans").get_json()["scans"][0]["id"]
    masked = test_client.get(f"/reports/{scan_id}/masked")
    assert masked.status_code == 200
    assert b"SuperSecret99" not in masked.data


def test_sample_dataset_scan_route_works(client):
    test_client, _cfg = client
    token = _extract_csrf(test_client.get("/upload").data)
    resp = test_client.post("/upload/sample/sample_customers.csv", data={"csrf_token": token}, follow_redirects=True)
    assert resp.status_code == 200
    assert test_client.get("/api/scans").get_json()["count"] == 1


def test_disallowed_sample_dataset_redirects(client):
    test_client, _cfg = client
    token = _extract_csrf(test_client.get("/upload").data)
    resp = test_client.post("/upload/sample/../../etc/passwd", data={"csrf_token": token})
    assert resp.status_code in (302, 404)


def test_empty_detection_categories_warns_user(client):
    test_client, _cfg = client
    tok = _extract_csrf(test_client.get("/upload").data)
    resp = test_client.post(
        "/upload",
        data={"csrf_token": tok, "settings_submitted": "1", "file": (io.BytesIO(b"Name\nRavi\n"), "opts.csv")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"Select at least one detection category" in resp.data


def test_email_only_toggle_skips_phones(client):
    test_client, _cfg = client
    tok = _extract_csrf(test_client.get("/upload").data)
    test_client.post(
        "/upload",
        data={"csrf_token": tok, "settings_submitted": "1", "detect_emails": "on", "file": (io.BytesIO(b"Email,Phone\na@b.com,9876543210\n"), "only_mail.csv")},
        content_type="multipart/form-data",
    )
    scan = test_client.get("/api/scans").get_json()["scans"][0]
    assert scan["email_count"] == 1 and scan["phone_count"] == 0
