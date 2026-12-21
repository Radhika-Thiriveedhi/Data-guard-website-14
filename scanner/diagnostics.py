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
