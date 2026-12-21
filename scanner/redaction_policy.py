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
