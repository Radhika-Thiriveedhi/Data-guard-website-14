"""Detector rule inventory and diagnostic coverage metadata."""

from __future__ import annotations

from typing import Dict, List

from .id_detector import BUILTIN_ID_PATTERNS


def summarize_builtin_coverage() -> Dict[str, object]:
    """Summarize deterministic built-in detection rules without running regexes."""
    id_rules: List[Dict[str, object]] = [
        {
            "rule_name": entry["rule_name"],
            "risk_level": entry["risk_level"],
            "confidence": entry["confidence"],
            "has_checksum_validator": entry.get("validator") is not None,
        }
        for entry in BUILTIN_ID_PATTERNS
    ]
    return {
        "categories": ["email", "phone", "id", "keyword", "custom"],
        "builtin_id_rules_count": len(id_rules),
        "checksum_backed_rules": sum(1 for r in id_rules if r["has_checksum_validator"]),
        "id_rules": id_rules,
    }


def evaluate_rule_efficiency(findings: List[Dict[str, object]]) -> List[Dict[str, object]]:
    """Aggregate detection hit counts and average confidence by rule name."""
    buckets: Dict[str, Dict[str, object]] = {}
    for item in findings:
        name = str(item.get("rule_name", "Unknown Rule"))
        entry = buckets.setdefault(
            name,
            {
                "rule_name": name,
                "category": item.get("category", "unknown"),
                "hits": 0,
                "confidence_sum": 0,
            },
        )
        entry["hits"] = int(entry["hits"]) + 1
        entry["confidence_sum"] = int(entry["confidence_sum"]) + int(item.get("confidence", 0))

    summary: List[Dict[str, object]] = []
    for entry in buckets.values():
        hits = max(1, int(entry["hits"]))
        summary.append(
            {
                "rule_name": entry["rule_name"],
                "category": entry["category"],
                "hits": entry["hits"],
                "avg_confidence": round(int(entry["confidence_sum"]) / hits, 1),
            }
        )
    return sorted(summary, key=lambda row: (-int(row["hits"]), str(row["rule_name"])))
