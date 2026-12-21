"""Read-only JSON API endpoints for health checks, scan metrics, and diagnostics."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from models.scan_model import CustomRuleModel, ScanModel
from utils.security import audit_environment_config

api_bp = Blueprint("api", __name__, url_prefix="/api")


def _load_scan_or_404(scan_id: int):
    scan = ScanModel.get_scan(scan_id)
    if scan is None:
        return None, (jsonify({"ok": False, "error": "Scan record not found."}), 404)
    return scan, None


@api_bp.route("/health")
def health_check():
    """Return service readiness, database reachability, and safe config posture."""
    metrics = ScanModel.get_dashboard_metrics()
    audit = audit_environment_config(current_app.config)
    return jsonify(
        {
            "ok": True,
            "service": "dataguard",
            "total_scans": metrics["total_scans"],
            "config_posture": audit,
        }
    )


@api_bp.route("/metrics/overview")
def api_metrics_overview():
    """Return aggregate privacy dashboard telemetry as JSON."""
    metrics = ScanModel.get_dashboard_metrics()
    rules = CustomRuleModel.list_rules(active_only=True)
    return jsonify({"ok": True, "metrics": metrics, "active_rules_count": len(rules)})


@api_bp.route("/scans")
def api_list_scans():
    """List recent scans with optional risk and file-type query filters."""
    risk = request.args.get("risk", "").strip()
    ftype = request.args.get("type", "").strip()
    search = request.args.get("q", "").strip()
    limit = min(200, max(1, request.args.get("limit", default=50, type=int)))
    items = ScanModel.list_scans(search=search, risk_level=risk, file_type=ftype, limit=limit)
    return jsonify({"ok": True, "count": len(items), "scans": items})
