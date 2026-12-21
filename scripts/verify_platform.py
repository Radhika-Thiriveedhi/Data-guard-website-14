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
