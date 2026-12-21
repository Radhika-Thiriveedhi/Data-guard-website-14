"""End-to-end scan orchestrator combining ingestion, detection, scoring, and masking."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .column_analyzer import analyze_columns
from .data_scanner import scan_file_content
from .file_reader import read_uploaded_file
from .risk_analyzer import analyze_overall_risk


def generate_scan_uid() -> str:
    """Create a readable unique identifier for each privacy scan."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    token = secrets.token_hex(3).upper()
    return f"DG-{stamp}-{token}"


def run_scan(
    file_path: Path | str,
    original_filename: str,
    file_type: Optional[str] = None,
    settings: Optional[Dict[str, bool]] = None,
    custom_rules: Optional[List[Dict[str, Any]]] = None,
    mask_mode: str = "partial",
    retention_policy: str = "delete_immediately",
    hash_pepper: str = "dataguard-local",
    max_rows: int = 25000,
    max_preview_rows: int = 2500,
) -> Dict[str, Any]:
    """Execute the full local scanning pipeline and return a persistence-safe result."""
    path = Path(file_path)
    file_size_bytes = path.stat().st_size

    content = read_uploaded_file(path, file_type=file_type, max_rows=max_rows)
    scan_data = scan_file_content(
        content=content,
        settings=settings,
        custom_rules=custom_rules,
        mask_mode=mask_mode,
        hash_pepper=hash_pepper,
        max_preview_rows=max_preview_rows,
    )

    column_profiles = analyze_columns(
        headers=content.headers,
        findings=scan_data["findings"],
        total_rows=content.row_count,
        file_type=content.file_type,
    )

    risk_summary = analyze_overall_risk(
        counts=scan_data["counts"],
        findings=scan_data["findings"],
        column_profiles=column_profiles,
        row_count=content.row_count,
        file_type=content.file_type,
    )

    return {
        "scan_uid": generate_scan_uid(),
        "original_filename": original_filename,
        "file_type": content.file_type,
        "file_size_bytes": file_size_bytes,
        "row_count": content.row_count,
        "column_count": content.column_count,
        "counts": scan_data["counts"],
        "sensitive_columns_count": risk_summary["sensitive_columns_count"],
        "risk_score": risk_summary["risk_score"],
        "risk_level": risk_summary["risk_level"],
        "mask_mode": mask_mode,
        "retention_policy": retention_policy,
        "upload_purged": retention_policy == "delete_immediately",
        "scan_settings": scan_data["settings"],
        "findings": scan_data["findings"],
        "column_profiles": column_profiles,
        "masked_preview": scan_data["masked_preview"],
        "summary": {
            "encoding": content.encoding,
            "delimiter": content.delimiter,
            "warnings": content.warnings,
            "affected_rows_count": risk_summary["affected_rows_count"],
            "affected_rows_pct": risk_summary["affected_rows_pct"],
            "recommendations": risk_summary["recommendations"],
            "heatmap_rows": scan_data["heatmap_rows"],
        },
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
