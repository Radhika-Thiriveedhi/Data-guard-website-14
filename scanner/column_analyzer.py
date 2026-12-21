"""Column-level sensitivity profiling and multi-category exposure analysis."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List


HEADER_SENSITIVITY_HINTS = {
    "email": ("email", "e-mail", "mail"),
    "phone": ("phone", "mobile", "cell", "tel", "whatsapp", "contact_no"),
    "id": ("ssn", "social_security", "aadhaar", "pan", "passport", "national_id", "tax_id", "card", "iban"),
    "credential": ("password", "passwd", "pwd", "secret", "token", "api_key", "private_key"),
    "personal": ("dob", "birth", "salary", "compensation", "address", "home_address"),
}

CATEGORY_WEIGHTS = {
    "id": 36,
    "custom": 30,
    "keyword": 28,
    "phone": 24,
    "email": 22,
}


def _detect_header_hint(column_name: str) -> str:
    lowered = column_name.strip().lower().replace(" ", "_")
    for label, terms in HEADER_SENSITIVITY_HINTS.items():
        if any(term in lowered for term in terms):
            return label
    return ""


def analyze_columns(
    headers: List[str],
    findings: List[Dict[str, Any]],
    total_rows: int,
    file_type: str = "csv",
) -> List[Dict[str, Any]]:
    """Compute risk scores, category diversity, and exposure metrics per column."""
    effective_headers = headers if file_type == "csv" else ["Line"]
    safe_total_rows = max(1, total_rows)

    by_column: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        col_key = "Line" if file_type == "txt" else finding["column_name"]
        by_column[col_key].append(finding)

    profiles: List[Dict[str, Any]] = []
    for idx, col_name in enumerate(effective_headers):
        col_findings = by_column.get(col_name, [])
        header_hint = _detect_header_hint(col_name) if file_type == "csv" else ""

        affected_rows = {f["row_number"] for f in col_findings}
        categories = sorted({f["category"] for f in col_findings})
        exposure_pct = round((len(affected_rows) / safe_total_rows) * 100.0, 1)

        if not col_findings:
            base_score = 12 if header_hint in {"id", "credential"} else (6 if header_hint else 0)
            risk_level = "Low" if base_score > 0 else "Safe"
            profiles.append(
                {
                    "column_name": col_name,
                    "column_index": idx,
                    "detected_categories": [],
                    "findings_count": 0,
                    "affected_rows_count": 0,
                    "exposure_pct": 0.0,
                    "risk_score": base_score,
                    "risk_level": risk_level,
                    "header_hint": header_hint,
                    "is_sensitive": False,
                    "is_multi_type": False,
                }
            )
            continue

        highest_cat_weight = max(CATEGORY_WEIGHTS.get(cat, 20) for cat in categories)
        has_high_finding = any(f["risk_level"] == "High" for f in col_findings)
        multi_type_bonus = max(0, len(categories) - 1) * 16
        density_bonus = round((exposure_pct / 100.0) * 32)
        header_bonus = 12 if header_hint else 0
        severity_bonus = 18 if has_high_finding else 6

        score = min(
            100,
            highest_cat_weight + multi_type_bonus + density_bonus + header_bonus + severity_bonus,
        )

        if score >= 60 or (has_high_finding and exposure_pct >= 25):
            risk_level = "High"
        elif score >= 28:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        profiles.append(
            {
                "column_name": col_name,
                "column_index": idx,
                "detected_categories": categories,
                "findings_count": len(col_findings),
                "affected_rows_count": len(affected_rows),
                "exposure_pct": exposure_pct,
                "risk_score": int(score),
                "risk_level": risk_level,
                "header_hint": header_hint,
                "is_sensitive": True,
                "is_multi_type": len(categories) > 1,
            }
        )

    return profiles
