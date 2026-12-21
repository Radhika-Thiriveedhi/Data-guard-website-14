"""File upload, validation, custom scan options, and sample dataset runner."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for

from models.scan_model import CustomRuleModel, ScanModel
from scanner.scan_engine import run_scan
from utils.file_handler import purge_stale_uploads, purge_upload_file, save_temporary_upload
from utils.security import is_safe_path
from utils.validators import validate_uploaded_file


upload_bp = Blueprint("upload", __name__)

ALLOWED_SAMPLE_FILES = {
    "sample_customers.csv",
    "sample_employees.csv",
    "sample_notes.txt",
}


def _extract_scan_settings(form_data) -> Dict[str, bool]:
    """Parse category checkboxes cleanly with sensible defaults."""
    # Hidden marker 'settings_submitted' distinguishes checkbox-unchecked from initial call
    if "settings_submitted" not in form_data:
        return {
            "detect_emails": True,
            "detect_phones": True,
            "detect_ids": True,
            "detect_keywords": True,
            "detect_custom": True,
        }
    return {
        "detect_emails": form_data.get("detect_emails") == "on",
        "detect_phones": form_data.get("detect_phones") == "on",
        "detect_ids": form_data.get("detect_ids") == "on",
        "detect_keywords": form_data.get("detect_keywords") == "on",
        "detect_custom": form_data.get("detect_custom") == "on",
    }


@upload_bp.route("/upload", methods=["GET", "POST"])
def upload_file():
    """Render upload studio or process an uploaded CSV/TXT file through the scanner."""
    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    purge_stale_uploads(upload_dir, max_age_minutes=current_app.config["STAGING_RETENTION_MINUTES"])

    if request.method == "GET":
        custom_rules = CustomRuleModel.list_rules()
        max_mb = round(current_app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024), 1)
        return render_template(
            "upload.html",
            custom_rules=custom_rules,
            max_mb=max_mb,
            sample_files=sorted(ALLOWED_SAMPLE_FILES),
        )

    uploaded = request.files.get("file")
    is_valid, error_msg, file_ext = validate_uploaded_file(
        uploaded,
        allowed_extensions=current_app.config["ALLOWED_EXTENSIONS"],
        max_bytes=current_app.config["MAX_CONTENT_LENGTH"],
    )
    if not is_valid:
        flash(error_msg, "danger")
        return redirect(url_for("upload.upload_file"))

    scan_settings = _extract_scan_settings(request.form)
    if not any(scan_settings.values()):
        flash("Select at least one detection category before starting a scan.", "warning")
        return redirect(url_for("upload.upload_file"))

    mask_mode = request.form.get("mask_mode", "partial")
    if mask_mode not in {"partial", "redacted"}:
        mask_mode = "partial"

    retention_policy = request.form.get("retention_policy", "delete_immediately")
    if retention_policy not in {"delete_immediately", "stage_15m"}:
        retention_policy = "delete_immediately"

    staged_path: Path | None = None
    try:
        staged_path, original_name = save_temporary_upload(uploaded, upload_dir)
        active_rules = CustomRuleModel.list_rules(active_only=True)
        result = run_scan(
            file_path=staged_path,
            original_filename=original_name,
            file_type=file_ext,
            settings=scan_settings,
            custom_rules=active_rules,
            mask_mode=mask_mode,
            retention_policy=retention_policy,
            hash_pepper=current_app.config["HASH_PEPPER"],
            max_rows=current_app.config["MAX_CSV_ROWS"],
            max_preview_rows=current_app.config["MAX_PREVIEW_ROWS"],
        )

        # Immediately remove temporary upload unless brief staging was explicitly requested
        if retention_policy == "delete_immediately":
            purged = purge_upload_file(staged_path, upload_dir)
            result["upload_purged"] = purged

        scan_id = ScanModel.create_scan(result)
        flash(
            f"Scan complete for {original_name}: {result['counts']['total_findings']} sensitive finding(s) detected "
            f"({result['risk_level']} risk).",
            "success" if result["risk_level"] in {"Clean", "Low"} else "warning",
        )
        return redirect(url_for("scan.scan_results", scan_id=scan_id))
    except ValueError as exc:
        if staged_path is not None:
            purge_upload_file(staged_path, upload_dir)
        flash(str(exc), "danger")
        return redirect(url_for("upload.upload_file"))
    except Exception:
        if staged_path is not None:
            purge_upload_file(staged_path, upload_dir)
        current_app.logger.exception("Unexpected error while scanning uploaded file")
        flash("Unable to process this file safely. Verify its formatting and try again.", "danger")
        return redirect(url_for("upload.upload_file"))


@upload_bp.route("/upload/sample/<sample_name>", methods=["POST"])
def scan_sample_file(sample_name: str):
    """Run an immediate privacy scan against one of the bundled demo datasets."""
    if sample_name not in ALLOWED_SAMPLE_FILES:
        flash("Requested sample dataset was not found.", "warning")
        return redirect(url_for("upload.upload_file"))

    sample_dir = Path(current_app.config["SAMPLE_DATA_FOLDER"])
    sample_path = sample_dir / sample_name
    if not is_safe_path(sample_dir, sample_path) or not sample_path.exists():
        flash("Sample dataset is unavailable on disk.", "danger")
        return redirect(url_for("upload.upload_file"))

    mask_mode = request.form.get("mask_mode", "partial")
    if mask_mode not in {"partial", "redacted"}:
        mask_mode = "partial"

    active_rules = CustomRuleModel.list_rules(active_only=True)
    result = run_scan(
        file_path=sample_path,
        original_filename=sample_name,
        settings=_extract_scan_settings(request.form),
        custom_rules=active_rules,
        mask_mode=mask_mode,
        retention_policy="delete_immediately",
        hash_pepper=current_app.config["HASH_PEPPER"],
        max_rows=current_app.config["MAX_CSV_ROWS"],
        max_preview_rows=current_app.config["MAX_PREVIEW_ROWS"],
    )
    result["upload_purged"] = True
    scan_id = ScanModel.create_scan(result)
    flash(
        f"Screened bundled sample '{sample_name}' — {result['counts']['total_findings']} findings detected.",
        "success",
    )
    return redirect(url_for("scan.scan_results", scan_id=scan_id))
