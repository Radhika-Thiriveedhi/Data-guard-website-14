"""Export redaction verification and policy compliance helpers."""

from __future__ import annotations

from typing import Dict, Iterable, List


REQUIRED_REDACTION_TOKENS = (
    "[REDACTED_EMAIL]",
    "[REDACTED_PHONE]",
    "[REDACTED_ID]",
    "[REDACTED_SECRET]",
    "[REDACTED_CUSTOM]",
)


def verify_zero_raw_leakage(raw_samples: Iterable[str], masked_payload_text: str) -> Dict[str, object]:
    """Ensure none of the sampled raw values appear inside a serialized masked payload."""
    leaked: List[str] = []
    for sample in raw_samples:
        cleaned = (sample or "").strip()
        if len(cleaned) >= 4 and cleaned in masked_payload_text:
            leaked.append(cleaned)
    return {"passed": len(leaked) == 0, "leaked_count": len(leaked)}


def classify_retention_mode(policy_name: str) -> Dict[str, object]:
    """Map retention mode identifier to human-readable staging behavior."""
    normalized = (policy_name or "").strip().lower()
    if normalized == "stage_15m":
        return {"policy": "stage_15m", "purge_immediately": False, "retention_minutes": 15}
    return {"policy": "delete_immediately", "purge_immediately": True, "retention_minutes": 0}


def summarize_masking_policy_coverage(mask_mode: str, retention_policy: str) -> Dict[str, object]:
    """Combine masking mode and retention policy into an export audit header dict."""
    mode = "redacted" if (mask_mode or "").strip().lower() == "redacted" else "partial"
    ret = classify_retention_mode(retention_policy)
    return {
        "mask_mode": mode,
        "retention_policy": ret["policy"],
        "auto_purged": ret["purge_immediately"],
    }
