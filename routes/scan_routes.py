"""Scan results overview, risk heatmap, and detailed findings explorer."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for

from models.scan_model import ScanModel
from utils.file_handler import purge_stale_uploads


scan_bp = Blueprint("scan", __name__)


@scan_bp.route("/scan/<int:scan_id>")
def scan_results(scan_id: int):
    """Display executive summary, column profiles, risk heatmap, and recommendations."""
    scan = ScanModel.get_scan(scan_id)
    if scan is None:
        abort(404)

    return render_template("scan_results.html", scan=scan)


@scan_bp.route("/scan/<int:scan_id>/risk-details")
def risk_details(scan_id: int):
    """Display filterable findings ledger and duplicate sensitive-value clusters."""
    scan = ScanModel.get_scan(scan_id)
    if scan is None:
        abort(404)

    category = request.args.get("category", "").strip()
    risk_level = request.args.get("risk", "").strip()
    duplicates_only = request.args.get("duplicates", "") == "1"
    search_query = request.args.get("q", "").strip()

    filtered_findings = ScanModel.get_findings(
        scan_id=scan_id,
        category=category,
        risk_level=risk_level,
        duplicates_only=duplicates_only,
        search=search_query,
    )

    return render_template(
        "risk_details.html",
        scan=scan,
        findings=filtered_findings,
        active_category=category,
        active_risk=risk_level,
        duplicates_only=duplicates_only,
        search_query=search_query,
    )


@scan_bp.route("/scan/<int:scan_id>/purge-upload", methods=["POST"])
def purge_staged_upload(scan_id: int):
    """Purge any temporary staged upload files immediately on user request."""
    scan = ScanModel.get_scan(scan_id)
    if scan is None:
        abort(404)

    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    purge_stale_uploads(upload_dir, max_age_minutes=0)
    ScanModel.mark_upload_purged(scan_id)
    flash("Temporary staging folder purged. Only masked scan metadata remains.", "success")
    return redirect(url_for("scan.scan_results", scan_id=scan_id))
