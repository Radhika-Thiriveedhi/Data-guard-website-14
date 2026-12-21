"""SQLite database initialization and connection management."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from flask import current_app, g


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_uid TEXT UNIQUE NOT NULL,
    original_filename TEXT NOT NULL,
    file_type TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    row_count INTEGER NOT NULL,
    column_count INTEGER NOT NULL,
    total_findings INTEGER NOT NULL DEFAULT 0,
    email_count INTEGER NOT NULL DEFAULT 0,
    phone_count INTEGER NOT NULL DEFAULT 0,
    id_count INTEGER NOT NULL DEFAULT 0,
    keyword_count INTEGER NOT NULL DEFAULT 0,
    custom_count INTEGER NOT NULL DEFAULT 0,
    duplicate_count INTEGER NOT NULL DEFAULT 0,
    sensitive_columns_count INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL,
    mask_mode TEXT NOT NULL DEFAULT 'partial',
    retention_policy TEXT NOT NULL DEFAULT 'delete_immediately',
    upload_purged INTEGER NOT NULL DEFAULT 1,
    scan_settings_json TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    masked_preview_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    category TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    confidence INTEGER NOT NULL DEFAULT 90,
    row_number INTEGER NOT NULL,
    column_name TEXT NOT NULL,
    masked_value TEXT NOT NULL,
    masked_context TEXT NOT NULL,
    value_hash TEXT NOT NULL,
    is_duplicate INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS column_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    column_name TEXT NOT NULL,
    column_index INTEGER NOT NULL,
    detected_categories_json TEXT NOT NULL,
    findings_count INTEGER NOT NULL DEFAULT 0,
    affected_rows_count INTEGER NOT NULL DEFAULT 0,
    exposure_pct REAL NOT NULL DEFAULT 0.0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL,
    header_hint TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS custom_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category_label TEXT NOT NULL DEFAULT 'custom',
    pattern TEXT NOT NULL,
    risk_level TEXT NOT NULL DEFAULT 'High',
    description TEXT NOT NULL DEFAULT '',
    mask_style TEXT NOT NULL DEFAULT 'partial',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_category ON scan_findings(scan_id, category);
CREATE INDEX IF NOT EXISTS idx_column_profiles_scan_id ON column_profiles(scan_id);
"""


DEFAULT_CUSTOM_RULES = [
    (
        "Internal Employee ID",
        "custom",
        r"\bEMP-\d{4,6}\b",
        "Medium",
        "Flags corporate employee identifiers formatted as EMP-XXXX.",
        "partial",
        1,
    ),
    (
        "Confidential Project Code",
        "custom",
        r"\bPRJ-[A-Z]{2,4}-\d{3,5}\b",
        "High",
        "Flags internal project reference codes such as PRJ-FIN-2041.",
        "partial",
        1,
    ),
]


def _resolve_db_path(db_path: Optional[Path | str] = None) -> Path:
    """Resolve target SQLite file path from argument or Flask app config."""
    if db_path is not None:
        return Path(db_path)
    return Path(current_app.config["DATABASE_PATH"])


def open_connection(db_path: Optional[Path | str] = None) -> sqlite3.Connection:
    """Open a configured SQLite connection outside or inside request context."""
    resolved = _resolve_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved), detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def get_db_connection() -> sqlite3.Connection:
    """Get per-request cached SQLite connection."""
    if "db_conn" not in g:
        g.db_conn = open_connection()
    return g.db_conn


def close_db(_exc: Optional[BaseException] = None) -> None:
    """Close cached database connection at end of request."""
    conn = g.pop("db_conn", None)
    if conn is not None:
        conn.close()


def init_db(db_path: Optional[Path | str] = None) -> None:
    """Create schema tables, indexes, and seed default custom rules once."""
    conn = open_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        existing_rules = conn.execute("SELECT COUNT(*) FROM custom_rules").fetchone()[0]
        if existing_rules == 0:
            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
            conn.executemany(
                """
                INSERT INTO custom_rules
                    (name, category_label, pattern, risk_level, description, mask_style, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [(*rule, now_iso) for rule in DEFAULT_CUSTOM_RULES],
            )
        conn.commit()
    finally:
        conn.close()
