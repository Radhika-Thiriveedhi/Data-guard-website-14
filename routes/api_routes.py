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


@api_bp.route("/scans/<int:scan_id>")
def api_get_scan(scan_id: int):
    """Fetch masked scan summary metadata without raw source records."""
    scan, err = _load_scan_or_404(scan_id)
    if err is not None:
        return err
    summary_payload = {
        key: scan[key]
        for key in (
            "id",
            "scan_uid",
            "original_filename",
            "file_type",
            "row_count",
            "column_count",
            "total_findings",
            "sensitive_columns_count",
            "risk_score",
            "risk_level",
            "upload_purged",
            "created_at",
        )
        if key in scan
    }
    return jsonify({"ok": True, "scan": summary_payload})


@api_bp.route("/scans/<int:scan_id>/findings")
def api_get_scan_findings(scan_id: int):
    """Return filtered masked findings for an existing scan."""
    scan, err = _load_scan_or_404(scan_id)
    if err is not None:
        return err
    findings = ScanModel.get_findings(
        scan_id=scan["id"],
        category=request.args.get("category", "").strip(),
        risk_level=request.args.get("risk", "").strip(),
        duplicates_only=request.args.get("duplicates", "") == "1",
        search=request.args.get("q", "").strip(),
    )
    return jsonify({"ok": True, "scan_uid": scan["scan_uid"], "count": len(findings), "findings": findings})


@api_bp.route("/scans/<int:scan_id>/columns")
def api_get_scan_columns(scan_id: int):
    """Return column-level exposure profiles for a completed scan."""
    scan, err = _load_scan_or_404(scan_id)
    if err is not None:
        return err
    columns = scan.get("column_profiles", [])
    return jsonify({"ok": True, "scan_uid": scan["scan_uid"], "columns": columns})


@api_bp.route("/rules")
def api_list_rules():
    """List custom regex rules and active state flags."""
    active_only = request.args.get("active", "") == "1"
    rules = CustomRuleModel.list_rules(active_only=active_only)
    return jsonify({"ok": True, "count": len(rules), "rules": rules})


@api_bp.route("/diagnostics")
def api_diagnostics():
    """Expose deterministic rule coverage diagnostics as JSON."""
    from scanner.diagnostics import summarize_builtin_coverage

    return jsonify({"ok": True, "coverage": summarize_builtin_coverage()})


@api_bp.route("/analytics/exposure")
def api_workspace_exposure():
    """Return workspace-wide PII exposure density and category analytics."""
    from scanner.exposure_analytics import summarize_workspace_exposure

    metrics = ScanModel.get_dashboard_metrics()
    return jsonify({"ok": True, "exposure": summarize_workspace_exposure(metrics)})


@api_bp.route("/scans/<int:scan_id>/exposure")
def api_scan_exposure(scan_id: int):
    """Return single-scan exposure density and hotspot analytics."""
    from scanner.exposure_analytics import summarize_scan_exposure

    scan, err = _load_scan_or_404(scan_id)
    if err is not None:
        return err
    return jsonify({"ok": True, "exposure": summarize_scan_exposure(scan)})


@api_bp.route("/analytics/masking")
def api_workspace_masking():
    """Return workspace upload purge hygiene and masking mode telemetry."""
    from scanner.masking_metrics import evaluate_mask_strength_grade, summarize_workspace_masking_posture

    scans = ScanModel.list_scans(limit=200)
    posture = summarize_workspace_masking_posture(scans)
    posture["grade"] = evaluate_mask_strength_grade(100.0, posture["purge_rate_pct"])
    return jsonify({"ok": True, "masking": posture})


@api_bp.route("/scans/<int:scan_id>/masking-audit")
def api_scan_masking_audit(scan_id: int):
    """Return masking completeness and column remediation queue for a scan."""
    from scanner.masking_metrics import audit_scan_masking_health

    scan, err = _load_scan_or_404(scan_id)
    if err is not None:
        return err
    return jsonify({"ok": True, "audit": audit_scan_masking_health(scan)})
