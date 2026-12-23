"""Offline smoke runner exercising Flask routes, CSV scan, and exports."""

from __future__ import annotations

import io
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from config import TestConfig


def run_smoke_verification() -> dict:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)

        class SmokeCfg(TestConfig):
            INSTANCE_DIR = root / "instance"
            DATABASE_PATH = INSTANCE_DIR / "smoke.db"
            UPLOAD_FOLDER = root / "uploads"
            REPORT_FOLDER = root / "reports"

        client = create_app(SmokeCfg).test_client()
        for path in ("/", "/dashboard", "/upload", "/history", "/reports", "/api/health"):
            resp = client.get(path)
            if resp.status_code != 200:
                raise RuntimeError(f"Smoke GET {path} failed with {resp.status_code}")
        tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', client.get("/upload").data).group(1).decode()
        resp = client.post(
            "/upload",
            data={"csrf_token": tok, "file": (io.BytesIO(b"Name,Email,Phone\nAli,ali@example.com,9876543210\n"), "smoke.csv")},
            content_type="multipart/form-data",
        )
        if resp.status_code not in (302, 303):
            raise RuntimeError(f"Smoke POST /upload failed: {resp.status_code}")
        scans = client.get("/api/scans").get_json()["scans"]
        sid = scans[0]["id"]
        pdf = client.get(f"/reports/{sid}/pdf")
        try:
            if not pdf.data.startswith(b"%PDF-"):
                raise RuntimeError("PDF export did not start with %PDF-")
        finally:
            pdf.close()
        for extra in ("/api/analytics/exposure", "/api/analytics/masking", f"/api/scans/{sid}/exposure", f"/api/scans/{sid}/masking-audit"):
            if client.get(extra).status_code != 200:
                raise RuntimeError(f"Smoke GET {extra} failed")
        return {"ok": True, "scan_uid": scans[0]["scan_uid"], "total_findings": scans[0]["total_findings"], "analytics_checked": True}


def main() -> int:
    summary = run_smoke_verification()
    print(f"smoke_complete={summary['ok']} scan_uid={summary['scan_uid']} findings={summary['total_findings']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
