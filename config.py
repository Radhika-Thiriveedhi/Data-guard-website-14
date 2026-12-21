"""Application configuration for DataGuard."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Default configuration with safe local-first privacy defaults."""

    APP_NAME = "DataGuard"
    APP_TAGLINE = "Sensitive Data Leakage Scanner"

    SECRET_KEY = os.environ.get("DATAGUARD_SECRET_KEY", os.urandom(32).hex())
    HASH_PEPPER = os.environ.get("DATAGUARD_HASH_PEPPER", "dataguard-local-fingerprint-v1")

    INSTANCE_DIR = BASE_DIR / "instance"
    DATABASE_PATH = Path(
        os.environ.get("DATAGUARD_DB_PATH", str(INSTANCE_DIR / "dataguard.db"))
    )
    UPLOAD_FOLDER = Path(
        os.environ.get("DATAGUARD_UPLOAD_FOLDER", str(BASE_DIR / "uploads"))
    )
    REPORT_FOLDER = Path(
        os.environ.get("DATAGUARD_REPORT_FOLDER", str(BASE_DIR / "generated_reports"))
    )
    SAMPLE_DATA_FOLDER = BASE_DIR / "sample_data"

    ALLOWED_EXTENSIONS = {"csv", "txt"}
    MAX_CONTENT_LENGTH = int(os.environ.get("DATAGUARD_MAX_FILE_BYTES", 10 * 1024 * 1024))
    MAX_PREVIEW_ROWS = int(os.environ.get("DATAGUARD_MAX_PREVIEW_ROWS", 2500))
    MAX_CSV_ROWS = int(os.environ.get("DATAGUARD_MAX_CSV_ROWS", 25000))
    MAX_TXT_LINES = int(os.environ.get("DATAGUARD_MAX_TXT_LINES", 25000))

    # Security and cookie defaults
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = 3600

    # Retention policy: delete raw uploaded files immediately after scanning by default
    DEFAULT_RETENTION_POLICY = "delete_immediately"
    STAGING_RETENTION_MINUTES = 15

    TESTING = False


class TestConfig(Config):
    """Isolated configuration for automated test execution."""

    TESTING = True
    SECRET_KEY = "test-secret-key-not-for-production"
    HASH_PEPPER = "test-hash-pepper"
