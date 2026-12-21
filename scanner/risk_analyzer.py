"""Overall file risk scoring and actionable remediation generator."""

from __future__ import annotations

from typing import Any, Dict, List


def analyze_overall_risk(
    counts: Dict[str, int],
    findings: List[Dict[str, Any]],
    column_profiles: List[Dict[str, Any]],
    row_count: int,
    file_type: str,
) -> Dict[str, Any]:
    """Compute overall risk score (0-100), risk classification, and remediation steps."""
    total_findings = counts.get("total_findings", 0)
    sensitive_cols = [col for col in column_profiles if col.get("is_sensitive")]
    sensitive_columns_count = len(sensitive_cols)

    if total_findings == 0:
        return {
            "risk_score": 0,
            "risk_level": "Clean",
            "sensitive_columns_count": 0,
            "affected_rows_count": 0,
            "affected_rows_pct": 0.0,
            "recommendations": [
                "No email, phone, structured ID, or credential patterns were triggered under the selected scan rules.",
                "Pattern screening can miss non-standard formats; perform a quick manual review before publishing externally.",
            ],
        }

    affected_rows = {f["row_number"] for f in findings}
    safe_rows = max(1, row_count)
    affected_rows_pct = round((len(affected_rows) / safe_rows) * 100.0, 1)

    high_count = sum(1 for f in findings if f["risk_level"] == "High")
    medium_count = sum(1 for f in findings if f["risk_level"] == "Medium")
    multi_type_cols = sum(1 for c in sensitive_cols if c.get("is_multi_type"))

    score = 0
    # Inherent sensitivity contributions
    score += min(45, high_count * 16)
    score += min(32, medium_count * 9)
    # Breadth across dataset
    score += min(24, round(affected_rows_pct * 0.24))
    # Multi-category exposure compounding (e.g., Email + Phone together)
    category_diversity = sum(
        1 for key in ("email", "phone", "id", "keyword", "custom") if counts.get(key, 0) > 0
    )
    if category_diversity >= 2:
        score += (category_diversity - 1) * 12
    score += multi_type_cols * 8
    if counts.get("duplicates", 0) > 0:
        score += min(8, counts["duplicates"] * 3)

    risk_score = max(5, min(100, int(score)))

    if risk_score >= 60 or high_count >= 3:
        risk_level = "High"
    elif risk_score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    recommendations: List[str] = []
    if counts.get("id", 0) > 0:
        recommendations.append(
            "Remove or tokenize government IDs, payment cards, and API tokens immediately before external export."
        )
    if counts.get("keyword", 0) > 0:
        recommendations.append(
            "Rotate any exposed passwords, secrets, or inline credentials and verify no production keys remain in text notes."
        )
    if counts.get("email", 0) > 0 or counts.get("phone", 0) > 0:
        flagged_names = ", ".join(c["column_name"] for c in sensitive_cols[:4])
        if file_type == "csv" and flagged_names:
            recommendations.append(
                f"Download the DataGuard Masked CSV or drop sensitive columns ({flagged_names}) before sharing with analysts or vendors."
            )
        else:
            recommendations.append(
                "Use the DataGuard Masked TXT export to redact personal email addresses and phone numbers prior to distribution."
            )
    if multi_type_cols > 0:
        multi_names = ", ".join(c["column_name"] for c in sensitive_cols if c.get("is_multi_type"))
        recommendations.append(
            f"Inspect mixed-content column(s) ({multi_names}) containing multiple sensitive data types in free-text fields."
        )
    if counts.get("duplicates", 0) > 0:
        recommendations.append(
            f"Review {counts['duplicates']} repeated sensitive value(s) appearing across multiple records to ensure deduplicated cleanup."
        )
    recommendations.append(
        "Reminder: DataGuard uses local pattern matching and should be used as preventive screening rather than sole compliance sign-off."
    )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "sensitive_columns_count": sensitive_columns_count,
        "affected_rows_count": len(affected_rows),
        "affected_rows_pct": affected_rows_pct,
        "recommendations": recommendations,
    }

RISK_TIER_WEIGHTS = {"Clean": 0, "Low": 1, "Medium": 2, "High": 3}


def get_risk_tier_weight(level: str) -> int:
    """Return numeric sort weight for a risk level label."""
    return RISK_TIER_WEIGHTS.get((level or "").strip().capitalize(), 0)
