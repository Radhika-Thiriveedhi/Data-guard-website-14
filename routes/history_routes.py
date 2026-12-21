"""Scan history archive, filtering, comparison, and record management."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, url_for

from models.scan_model import ScanModel


history_bp = Blueprint("history", __name__)


@history_bp.route("/history")
def scan_history():
    """Render searchable, filterable history of previous privacy scans."""
    search_query = request.args.get("q", "").strip()
    risk_filter = request.args.get("risk", "").strip()
    type_filter = request.args.get("type", "").strip()

    scans = ScanModel.list_scans(
        search=search_query,
        risk_level=risk_filter,
        file_type=type_filter,
        limit=200,
    )

    compare_a_id = request.args.get("compare_a", type=int)
    compare_b_id = request.args.get("compare_b", type=int)
    compare_pair = None
    if compare_a_id and compare_b_id and compare_a_id != compare_b_id:
        scan_a = ScanModel.get_scan(compare_a_id)
        scan_b = ScanModel.get_scan(compare_b_id)
        if scan_a and scan_b:
            compare_pair = (scan_a, scan_b)

    return render_template(
        "history.html",
        scans=scans,
        search_query=search_query,
        risk_filter=risk_filter,
        type_filter=type_filter,
        compare_pair=compare_pair,
        compare_a_id=compare_a_id,
        compare_b_id=compare_b_id,
    )


@history_bp.route("/history/<int:scan_id>/delete", methods=["POST"])
def delete_scan_record(scan_id: int):
    """Delete a single scan record from SQLite history."""
    if ScanModel.delete_scan(scan_id):
        flash("Scan record removed from history.", "success")
    else:
        flash("Scan record was not found.", "warning")
    return redirect(url_for("history.scan_history"))


@history_bp.route("/history/clear", methods=["POST"])
def clear_scan_history():
    """Delete all stored scan history records."""
    removed_count = ScanModel.clear_all_scans()
    flash(f"Cleared {removed_count} scan record(s) from local history.", "success")
    return redirect(url_for("history.scan_history"))
