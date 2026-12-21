"""Deterministic masking and cryptographic fingerprinting utilities."""

from __future__ import annotations

import hashlib
import hmac
from typing import Dict, List


CATEGORY_REDACTION_TOKENS = {
    "email": "[REDACTED_EMAIL]",
    "phone": "[REDACTED_PHONE]",
    "id": "[REDACTED_ID]",
    "keyword": "[REDACTED_SECRET]",
    "custom": "[REDACTED_CUSTOM]",
}


def mask_email(value: str, mode: str = "partial") -> str:
    """Mask an email local-part while keeping domain context for auditability."""
    cleaned = value.strip()
    if "@" not in cleaned:
        return "[REDACTED_EMAIL]" if mode == "redacted" else "*" * min(len(cleaned), 8)
    if mode == "redacted":
        return CATEGORY_REDACTION_TOKENS["email"]

    local_part, domain = cleaned.split("@", 1)
    if len(local_part) <= 1:
        masked_local = "*"
    else:
        stars = "*" * min(len(local_part) - 1, 8)
        masked_local = f"{local_part[0]}{stars}"
    return f"{masked_local}@{domain}"


def mask_phone(value: str, mode: str = "partial") -> str:
    """Mask middle digits of a phone number while keeping format and outer 2+2 digits."""
    if mode == "redacted":
        return CATEGORY_REDACTION_TOKENS["phone"]

    digit_indices = [idx for idx, ch in enumerate(value) if ch.isdigit()]
    total_digits = len(digit_indices)
    if total_digits <= 4:
        return "".join("*" if ch.isdigit() else ch for ch in value)

    # Reveal first 2 digits and last 2 digits (matches 9876543210 -> 98******10)
    visible_indices = set(digit_indices[:2] + digit_indices[-2:])
    chars = list(value)
    for idx in digit_indices:
        if idx not in visible_indices:
            chars[idx] = "*"
    return "".join(chars)


def mask_id(value: str, mode: str = "partial") -> str:
    """Mask sensitive IDs, SSNs, or card numbers while keeping at most trailing 4 chars."""
    if mode == "redacted":
        return CATEGORY_REDACTION_TOKENS["id"]

    alnum_indices = [idx for idx, ch in enumerate(value) if ch.isalnum()]
    total = len(alnum_indices)
    if total <= 4:
        return "".join("*" if ch.isalnum() else ch for ch in value)

    # Reveal trailing 4 chars for >= 9-char numeric IDs (SSN/cards), or 2+2 for shorter IDs
    if total >= 9 and sum(value[i].isdigit() for i in alnum_indices) >= total - 2:
        visible = set(alnum_indices[-4:])
    elif total >= 8:
        visible = set(alnum_indices[:2] + alnum_indices[-2:])
    else:
        visible = set(alnum_indices[-2:])

    chars = list(value)
    for idx in alnum_indices:
        if idx not in visible:
            chars[idx] = "*"
    return "".join(chars)


def mask_secret(value: str, mode: str = "partial") -> str:
    """Mask credential assignments (e.g. password=Secret123) or standalone secrets."""
    for separator in ("=", ":"):
        if separator in value:
            key_part, secret_part = value.split(separator, 1)
            leading_ws = len(secret_part) - len(secret_part.lstrip(" "))
            ws_prefix = secret_part[:leading_ws]
            secret_body = secret_part[leading_ws:]
            if mode == "redacted":
                return f"{key_part}{separator}{ws_prefix}{CATEGORY_REDACTION_TOKENS['keyword']}"
            if not secret_body:
                return value
            masked_body = "*" * max(4, min(len(secret_body), 12))
            return f"{key_part}{separator}{ws_prefix}{masked_body}"

    if mode == "redacted":
        return CATEGORY_REDACTION_TOKENS["keyword"]
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}{'*' * min(len(value) - 2, 10)}"


def mask_custom(value: str, mode: str = "partial") -> str:
    """Mask custom pattern matches cleanly."""
    if mode == "redacted":
        return CATEGORY_REDACTION_TOKENS["custom"]
    return mask_id(value, mode="partial")


def mask_value(value: str, category: str, mode: str = "partial") -> str:
    """Dispatch masking according to detected category and chosen mode."""
    normalized = category.lower()
    if normalized == "email":
        return mask_email(value, mode=mode)
    if normalized == "phone":
        return mask_phone(value, mode=mode)
    if normalized == "id":
        return mask_id(value, mode=mode)
    if normalized == "keyword":
        return mask_secret(value, mode=mode)
    return mask_custom(value, mode=mode)


def _select_non_overlapping_spans(spans: List[Dict]) -> List[Dict]:
    """Resolve overlapping spans by preferring higher priority/risk and longer span."""
    priority = {"id": 5, "keyword": 4, "custom": 3, "email": 2, "phone": 1}
    ordered = sorted(
        spans,
        key=lambda s: (
            s["start"],
            -(s["end"] - s["start"]),
            -priority.get(s.get("category", ""), 0),
        ),
    )
    selected: List[Dict] = []
    current_end = -1
    for span in ordered:
        if span["start"] >= current_end:
            selected.append(span)
            current_end = span["end"]
    return selected


def mask_text_spans(text: str, spans: List[Dict], mode: str = "partial") -> str:
    """Replace only matched sensitive spans in a string while keeping surrounding text."""
    if not text or not spans:
        return text

    maskable = [s for s in spans if s.get("should_mask", True)]
    if not maskable:
        return text

    resolved = _select_non_overlapping_spans(maskable)
    chunks: List[str] = []
    cursor = 0
    for span in resolved:
        start, end = span["start"], span["end"]
        chunks.append(text[cursor:start])
        raw_segment = text[start:end]
        chunks.append(mask_value(raw_segment, span["category"], mode=mode))
        cursor = end
    chunks.append(text[cursor:])
    return "".join(chunks)


def build_context_excerpt(
    masked_text: str,
    max_len: int = 96,
) -> str:
    """Create a compact, already-masked context snippet safe for storage and reports."""
    compact = " ".join(masked_text.split())
    if len(compact) <= max_len:
        return compact
    return f"{compact[: max_len - 3]}..."


def fingerprint_value(value: str, pepper: str = "dataguard-local") -> str:
    """Create a one-way keyed SHA-256 fingerprint for duplicate tracking."""
    normalized = " ".join(value.strip().lower().split())
    digest = hmac.new(
        pepper.encode("utf-8"),
        normalized.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return digest[:24]


def short_fingerprint(digest_hex: str, length: int = 10) -> str:
    """Return a compact uppercase prefix of a salted SHA-256 fingerprint."""
    cleaned = (digest_hex or "").strip()
    return cleaned[: max(4, min(32, int(length)))].upper()
