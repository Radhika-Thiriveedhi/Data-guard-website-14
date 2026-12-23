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
