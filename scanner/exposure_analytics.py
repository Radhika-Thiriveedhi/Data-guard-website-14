"""Exposure density, PII category breakdown, and hotspot analytics."""

from __future__ import annotations

from typing import Any, Dict, List

CATEGORIES = ("email", "phone", "id", "keyword", "custom")


def compute_category_breakdown(category_totals: Dict[str, int]) -> List[Dict[str, Any]]:
    """Compute share percentage and volume per PII category cleanly."""
    clean_counts = {cat: max(0, int(category_totals.get(cat, 0))) for cat in CATEGORIES}
    total = sum(clean_counts.values())
    rows: List[Dict[str, Any]] = []
    for cat in CATEGORIES:
        count = clean_counts[cat]
        share = round((count / total) * 100.0, 1) if total > 0 else 0.0
        rows.append({"category": cat, "count": count, "share_pct": share})
    return sorted(rows, key=lambda item: (-int(item["count"]), str(item["category"])))


def compute_row_exposure_density(total_findings: int, row_count: int) -> Dict[str, Any]:
    """Calculate average findings per row and qualitative exposure band."""
    safe_rows = max(1, int(row_count))
    findings = max(0, int(total_findings))
    density = round(findings / safe_rows, 3)
    if findings == 0:
        band = "None"
    elif density >= 1.0:
        band = "Critical"
    elif density >= 0.35:
        band = "Elevated"
    else:
        band = "Low"
    return {"findings": findings, "row_count": safe_rows, "density_per_row": density, "band": band}


def rank_exposure_hotspots(column_profiles: List[Dict[str, Any]], limit: int = 5) -> List[Dict[str, Any]]:
    """Return top sensitive columns ordered by risk score and finding count."""
    def _hits(col: Dict[str, Any]) -> int:
        return int(col.get("findings_count", col.get("total_hits", 0)))

    def _score(col: Dict[str, Any]) -> int:
        return int(col.get("risk_score", col.get("sensitivity_score", 0)))

    sensitive = [col for col in column_profiles if col.get("is_sensitive") or _hits(col) > 0]
    ordered = sorted(
        sensitive,
        key=lambda col: (-_score(col), -_hits(col), str(col.get("column_name", ""))),
    )
    return [
        {
            "column_name": str(col.get("column_name", "")),
            "findings_count": _hits(col),
            "risk_score": _score(col),
            "is_multi_type": bool(col.get("is_multi_type", len(col.get("detected_categories", [])) > 1)),
        }
        for col in ordered[: max(1, int(limit))]
    ]


def calculate_duplicate_recurrence(duplicate_count: int, total_findings: int) -> Dict[str, Any]:
    """Compute share of findings belonging to repeated value fingerprints."""
    dups = max(0, int(duplicate_count))
    total = max(0, int(total_findings))
    ratio = round((dups / total) * 100.0, 1) if total > 0 else 0.0
    return {"duplicate_groups": dups, "recurrence_pct": min(100.0, ratio)}


def summarize_workspace_exposure(metrics: Dict[str, Any]) -> Dict[str, Any]:
    """Build a structured workspace exposure analytics snapshot from dashboard metrics."""
    totals = metrics.get("category_totals", {})
    breakdown = compute_category_breakdown(totals)
    total_scans = int(metrics.get("total_scans", 0))
    high_files = int(metrics.get("high_risk_files", 0))
    high_rate = round((high_files / total_scans) * 100.0, 1) if total_scans > 0 else 0.0
    return {
        "total_scans": total_scans,
        "total_findings": int(metrics.get("total_findings", 0)),
        "avg_risk_score": float(metrics.get("avg_risk_score", 0.0)),
        "high_risk_rate_pct": high_rate,
        "alert_band": classify_workspace_alert_band(high_rate),
        "category_breakdown": breakdown,
        "duplicate_recurrence": calculate_duplicate_recurrence(
            int(totals.get("duplicates", 0)),
            int(metrics.get("total_findings", 0)),
        ),
    }


def summarize_scan_exposure(scan: Dict[str, Any]) -> Dict[str, Any]:
    """Build an exposure analytics payload for a single completed scan record."""
    cat_counts = {cat: int(scan.get(f"{cat}_count", 0)) for cat in CATEGORIES}
    return {
        "scan_uid": scan.get("scan_uid", ""),
        "density": compute_row_exposure_density(int(scan.get("total_findings", 0)), int(scan.get("row_count", 0))),
        "category_breakdown": compute_category_breakdown(cat_counts),
        "hotspots": rank_exposure_hotspots(scan.get("column_profiles", []), limit=5),
        "duplicate_recurrence": calculate_duplicate_recurrence(
            int(scan.get("duplicate_count", 0)),
            int(scan.get("total_findings", 0)),
        ),
    }


def classify_workspace_alert_band(high_risk_rate_pct: float) -> str:
    """Classify workspace exposure level by high-risk dataset share."""
    rate = float(high_risk_rate_pct)
    if rate >= 50.0:
        return "Action-Required"
    if rate >= 15.0:
        return "Watch"
    return "Clear"


def summarize_multi_type_columns(column_profiles: List[Dict[str, Any]]) -> List[str]:
    """List names of columns triggering more than one sensitive category."""
    return sorted(
        str(col.get("column_name", ""))
        for col in column_profiles
        if col.get("is_multi_type")
    )
