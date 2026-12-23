"""Column risk ranking and masking completeness analytics."""

from __future__ import annotations

from typing import Any, Dict, List


def compute_masking_completeness(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute share of findings carrying non-empty masked values and SHA hashes."""
    total = len(findings)
    if total == 0:
        return {"total_findings": 0, "properly_masked": 0, "completeness_pct": 100.0}

    masked_ok = sum(
        1
        for item in findings
        if str(item.get("masked_value", "")).strip() and str(item.get("value_hash", "")).strip()
    )
    pct = round((masked_ok / total) * 100.0, 1)
    return {"total_findings": total, "properly_masked": masked_ok, "completeness_pct": pct}


def format_column_risk_badge(score: int) -> Dict[str, str]:
    """Map column sensitivity score (0-100) to consistent badge label and tone."""
    val = max(0, min(100, int(score)))
    if val >= 70:
        return {"label": "Critical", "tone": "crimson"}
    if val >= 40:
        return {"label": "Moderate", "tone": "amber"}
    if val > 0:
        return {"label": "Guarded", "tone": "sage"}
    return {"label": "Clean", "tone": "neutral"}


def build_remediation_queue(column_profiles: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Order sensitive columns into an actionable remediation priority queue."""
    queue: List[Dict[str, Any]] = []
    for col in column_profiles:
        score = int(col.get("risk_score", col.get("sensitivity_score", 0)))
        hits = int(col.get("findings_count", col.get("total_hits", 0)))
        if hits == 0 and not col.get("is_sensitive"):
            continue
        badge = format_column_risk_badge(score)
        queue.append(
            {
                "column_name": str(col.get("column_name", "")),
                "hits": hits,
                "risk_score": score,
                "badge_label": badge["label"],
                "badge_tone": badge["tone"],
            }
        )
    return sorted(queue, key=lambda row: (-int(row["risk_score"]), -int(row["hits"]), str(row["column_name"])))


def audit_scan_masking_health(scan: Dict[str, Any]) -> Dict[str, Any]:
    """Assemble full masking completeness and remediation metrics for one scan."""
    completeness = compute_masking_completeness(scan.get("findings", []))
    queue = build_remediation_queue(scan.get("column_profiles", []))
    return {
        "scan_uid": scan.get("scan_uid", ""),
        "mask_mode": scan.get("mask_mode", "partial"),
        "upload_purged": bool(scan.get("upload_purged", 1)),
        "completeness": completeness,
        "remediation_queue": queue,
    }


def summarize_workspace_masking_posture(scans: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize upload purge coverage and masking modes across recent scans."""
    total = len(scans)
    purged = sum(1 for s in scans if int(s.get("upload_purged", 1)) == 1)
    redacted_mode = sum(1 for s in scans if s.get("mask_mode") == "redacted")
    purge_rate = round((purged / total) * 100.0, 1) if total > 0 else 100.0
    return {
        "evaluated_scans": total,
        "purged_scans": purged,
        "purge_rate_pct": purge_rate,
        "redacted_mode_scans": redacted_mode,
        "partial_mode_scans": total - redacted_mode,
    }


def evaluate_mask_strength_grade(completeness_pct: float, purge_rate_pct: float) -> str:
    """Assign A/B/C posture grade based on masking completeness and upload purge rate."""
    avg = (float(completeness_pct) + float(purge_rate_pct)) / 2.0
    if avg >= 95.0:
        return "A"
    if avg >= 80.0:
        return "B"
    return "C"


def format_remediation_summary(queue: List[Dict[str, Any]]) -> str:
    """Create a one-line prioritized column summary string."""
    if not queue:
        return "No sensitive columns require remediation."
    top = ", ".join(f"{item['column_name']} ({item['badge_label']})" for item in queue[:3])
    return f"Priority columns: {top}"
