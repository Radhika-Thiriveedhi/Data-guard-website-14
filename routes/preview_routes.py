"""Interactive masked data preview, before/after diff, and heatmap viewer."""

from __future__ import annotations

import math

from flask import Blueprint, abort, render_template, request

from models.scan_model import ScanModel


preview_bp = Blueprint("preview", __name__)


@preview_bp.route("/preview/<int:scan_id>")
def data_preview(scan_id: int):
    """Display masked CSV/TXT preview with before/after comparison and heatmap views."""
    scan = ScanModel.get_scan(scan_id)
    if scan is None:
        abort(404)

    preview = scan.get("masked_preview", {})
    all_rows = preview.get("rows", [])
    headers = preview.get("headers", [])

    view_mode = request.args.get("view", "masked")
    if view_mode not in {"masked", "compare", "heatmap"}:
        view_mode = "masked"

    only_flagged = request.args.get("only_flagged", "") == "1"
    search_query = request.args.get("q", "").strip().lower()

    filtered_rows = all_rows
    if only_flagged:
        filtered_rows = [r for r in filtered_rows if r.get("row_risk", "Safe") != "Safe"]

    if search_query:
        filtered_rows = [
            r
            for r in filtered_rows
            if search_query in str(r.get("row_number", ""))
            or any(search_query in str(val).lower() for val in r.get("cells", {}).values())
        ]

    per_page = 50
    total_filtered = len(filtered_rows)
    total_pages = max(1, math.ceil(total_filtered / per_page))
    try:
        page = max(1, min(total_pages, int(request.args.get("page", 1))))
    except ValueError:
        page = 1

    start_idx = (page - 1) * per_page
    paged_rows = filtered_rows[start_idx : start_idx + per_page]

    return render_template(
        "data_preview.html",
        scan=scan,
        headers=headers,
        rows=paged_rows,
        view_mode=view_mode,
        only_flagged=only_flagged,
        search_query=request.args.get("q", "").strip(),
        page=page,
        total_pages=total_pages,
        total_filtered=total_filtered,
        total_available=len(all_rows),
        truncated=preview.get("truncated", False),
    )
