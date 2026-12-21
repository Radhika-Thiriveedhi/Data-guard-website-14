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
