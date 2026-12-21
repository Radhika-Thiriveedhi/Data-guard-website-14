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
