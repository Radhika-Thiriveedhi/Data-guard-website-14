"""Structural inspection helpers for pre-scan CSV and TXT input hygiene."""

from __future__ import annotations

import csv
import io
from typing import Dict, List


def inspect_csv_structure(text: str) -> Dict[str, object]:
    """Inspect CSV column consistency and row counts without external IO."""
    cleaned = (text or "").strip()
    if not cleaned:
        return {"valid": False, "headers": [], "row_count": 0, "ragged_rows": 0}

    reader = csv.reader(io.StringIO(cleaned))
    rows: List[List[str]] = list(reader)
    if not rows:
        return {"valid": False, "headers": [], "row_count": 0, "ragged_rows": 0}

    headers = [h.strip() for h in rows[0]]
    data_rows = rows[1:]
    ragged = sum(1 for r in data_rows if len(r) != len(headers))
    return {
        "valid": len(headers) > 0 and ragged == 0,
        "headers": headers,
        "row_count": len(data_rows),
        "ragged_rows": ragged,
    }


def inspect_txt_lines(text: str) -> Dict[str, object]:
    """Count total, blank, and non-empty lines for plain-text screening readiness."""
    lines = (text or "").splitlines()
    non_empty = [ln for ln in lines if ln.strip()]
    return {
        "total_lines": len(lines),
        "non_empty_lines": len(non_empty),
        "blank_lines": len(lines) - len(non_empty),
        "has_content": len(non_empty) > 0,
    }
