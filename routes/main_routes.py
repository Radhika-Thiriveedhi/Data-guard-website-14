"""Primary landing page, operational dashboard, and custom rule endpoints."""

from __future__ import annotations

import re

from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for

from models.scan_model import CustomRuleModel, ScanModel
from utils.validators import validate_custom_rule_input


main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    """Render the humanized DataGuard overview and quick-start workspace."""
    metrics = ScanModel.get_dashboard_metrics()
    rules = CustomRuleModel.list_rules()
    return render_template("index.html", metrics=metrics, rules_count=len(rules))


@main_bp.route("/dashboard")
def dashboard():
    """Render analytics dashboard with risk distribution, column hotspots, and recent scans."""
    metrics = ScanModel.get_dashboard_metrics()
    return render_template("dashboard.html", metrics=metrics)


@main_bp.route("/rules/create", methods=["POST"])
def create_custom_rule():
    """Validate and save a new company-specific custom detection regex rule."""
    name = request.form.get("name", "")
    pattern = request.form.get("pattern", "")
    risk_level = request.form.get("risk_level", "High")
    description = request.form.get("description", "")

    valid, err = validate_custom_rule_input(name, pattern, risk_level)
    if not valid:
        flash(err, "danger")
        return redirect(url_for("upload.upload_file", _anchor="custom-rules"))

    CustomRuleModel.create_rule(
        name=name,
        pattern=pattern,
        risk_level=risk_level.strip().capitalize(),
        description=description,
    )
    flash(f"Custom detection rule '{name.strip()}' added and activated.", "success")
    return redirect(url_for("upload.upload_file", _anchor="custom-rules"))


@main_bp.route("/rules/<int:rule_id>/toggle", methods=["POST"])
def toggle_custom_rule(rule_id: int):
    """Enable or disable a custom detection rule."""
    new_state = CustomRuleModel.toggle_rule(rule_id)
    if new_state is None:
        flash("Custom rule not found.", "warning")
    else:
        status_label = "enabled" if new_state else "paused"
        flash(f"Detection rule {status_label}.", "success")
    return redirect(url_for("upload.upload_file", _anchor="custom-rules"))


@main_bp.route("/rules/<int:rule_id>/delete", methods=["POST"])
def delete_custom_rule(rule_id: int):
    """Remove a custom detection rule."""
    if CustomRuleModel.delete_rule(rule_id):
        flash("Custom detection rule deleted.", "success")
    else:
        flash("Custom rule not found.", "warning")
    return redirect(url_for("upload.upload_file", _anchor="custom-rules"))


@main_bp.route("/api/test-rule", methods=["POST"])
def test_custom_rule():
    """Dry-run a custom regex pattern against sample text for immediate feedback."""
    payload = request.get_json(silent=True) or {}
    pattern = (payload.get("pattern") or "").strip()
    sample_text = payload.get("sample_text") or ""

    valid, err = validate_custom_rule_input("Preview Rule", pattern, "High")
    if not valid:
        return jsonify({"ok": False, "error": err, "matches": []}), 400

    compiled = re.compile(pattern)
    matches = [m.group(0) for m in compiled.finditer(sample_text) if m.end() > m.start()]
    return jsonify({"ok": True, "count": len(matches), "matches": matches[:10]})
