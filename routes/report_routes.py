"""Privacy report hub and downloadable PDF, Masked Data, and JSON exports."""

from __future__ import annotations

import io
import json
from pathlib import Path

from flask import Blueprint, abort, current_app, render_template, send_file

from models.scan_model import ScanModel
from utils.file_handler import build_masked_csv_bytes, build_masked_txt_bytes
from utils.helpers import generate_pdf_report
from utils.security import safe_join_directory


report_bp = Blueprint("report", __name__)


@report_bp.route("/reports")
def reports_hub():
    """List scans with direct downloads for PDF reports and masked exports."""
    scans = ScanModel.list_scans(limit=100)
    return render_template("reports.html", scans=scans)


@report_bp.route("/reports/<int:scan_id>/pdf")
def download_pdf_report(scan_id: int):
    """Build and download a privacy screening PDF report via ReportLab."""
    scan = ScanModel.get_scan(scan_id)
    if scan is None:
        abort(404)

    report_dir = Path(current_app.config["REPORT_FOLDER"])
    filename = f"DataGuard_Report_{scan['scan_uid']}.pdf"
    output_path = safe_join_directory(report_dir, filename)
    generate_pdf_report(scan, output_path)

    return send_file(
        str(output_path),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


@report_bp.route("/reports/<int:scan_id>/masked")
def download_masked_data(scan_id: int):
    """Download the masked CSV or TXT version of the scanned file."""
    scan = ScanModel.get_scan(scan_id)
    if scan is None:
        abort(404)

    stem = Path(scan["original_filename"]).stem or "dataset"
    if scan["file_type"] == "csv":
        payload = build_masked_csv_bytes(scan)
        download_name = f"masked_{stem}.csv"
        mimetype = "text/csv; charset=utf-8"
    else:
        payload = build_masked_txt_bytes(scan)
        download_name = f"masked_{stem}.txt"
        mimetype = "text/plain; charset=utf-8"

    return send_file(
        io.BytesIO(payload),
        mimetype=mimetype,
        as_attachment=True,
        download_name=download_name,
    )


@report_bp.route("/reports/<int:scan_id>/json")
def download_json_summary(scan_id: int):
    """Download a privacy-safe JSON audit summary containing only masked excerpts."""
    scan = ScanModel.get_scan(scan_id)
    if scan is None:
        abort(404)

    safe_export = {
        "scan_uid": scan["scan_uid"],
        "original_filename": scan["original_filename"],
        "file_type": scan["file_type"],
        "file_size_bytes": scan["file_size_bytes"],
        "row_count": scan["row_count"],
        "column_count": scan["column_count"],
        "risk_score": scan["risk_score"],
        "risk_level": scan["risk_level"],
        "counts": {
            "total_findings": scan["total_findings"],
            "email": scan["email_count"],
            "phone": scan["phone_count"],
            "id": scan["id_count"],
            "keyword": scan["keyword_count"],
            "custom": scan["custom_count"],
            "duplicates": scan["duplicate_count"],
        },
        "column_profiles": scan.get("column_profiles", []),
        "recommendations": scan.get("summary", {}).get("recommendations", []),
        "findings": [
            {
                "row_number": f["row_number"],
                "column_name": f["column_name"],
                "category": f["category"],
                "rule_name": f["rule_name"],
                "risk_level": f["risk_level"],
                "masked_value": f["masked_value"],
                "is_duplicate": bool(f["is_duplicate"]),
            }
            for f in scan.get("findings", [])
        ],
        "created_at": scan["created_at"],
    }
    raw_bytes = json.dumps(safe_export, indent=2).encode("utf-8")
    return send_file(
        io.BytesIO(raw_bytes),
        mimetype="application/json",
        as_attachment=True,
        download_name=f"DataGuard_Summary_{scan['scan_uid']}.json",
    )
