"""Phone number detection module with false-positive filtering."""

from __future__ import annotations

import re
from typing import Dict, List


PHONE_PATTERNS = (
    # International E.164 or separated format: +1 415 555 0192, +91-98765-43210
    re.compile(
        r"(?<!\w)(\+\d{1,3}[\s.\-]?(?:\(?\d{2,5}\)?[\s.\-]?){2,4}\d{2,5})(?!\w)"
    ),
    # Parenthesized area code: (415) 555-0192
    re.compile(
        r"(?<!\w)(\(\d{3}\)[\s.\-]?\d{3}[\s.\-]?\d{4})(?!\w)"
    ),
    # Separated domestic 10-digit formats: 415-555-0192, 98765 43210
    re.compile(
        r"(?<!\d)(\d{3}[\s.\-]\d{3}[\s.\-]\d{4}|\d{5}[\s.\-]\d{5})(?!\d)"
    ),
    # Standalone 10-digit number: 9876543210, 4155550192
    re.compile(r"(?<![\d.\-+])(\d{10})(?![\d.\-])"),
)

DATE_LIKE_REGEX = re.compile(r"^\d{4}[-/]\d{2}[-/]\d{2}$|^\d{2}[-/]\d{2}[-/]\d{4}$")
IP_LIKE_REGEX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

PHONE_HEADER_HINTS = ("phone", "mobile", "cell", "tel", "contact", "whatsapp", "fax")
NON_PHONE_HEADER_HINTS = (
    "amount", "price", "salary", "revenue", "balance", "timestamp", "epoch",
    "invoice", "order_id", "zip", "postal", "qty", "quantity", "budget",
)


def _is_plausible_phone(candidate: str, has_formatting: bool, column_hint: str) -> bool:
    """Filter out dates, IPs, repeated zeroes, and numeric non-phone columns."""
    if DATE_LIKE_REGEX.match(candidate) or IP_LIKE_REGEX.match(candidate):
        return False

    digits = [ch for ch in candidate if ch.isdigit()]
    if not (10 <= len(digits) <= 15):
        return False

    if len(set(digits)) == 1 and digits[0] == "0":
        return False

    hint = column_hint.lower()
    if not has_formatting and any(bad in hint for bad in NON_PHONE_HEADER_HINTS):
        return False

    # Bare 10-digit numbers starting with 0 are rarely valid standalone numbers unless phone column
    if not has_formatting and candidate.startswith("0"):
        return any(good in hint for good in PHONE_HEADER_HINTS)

    return True


def detect_phones(text: str, column_hint: str = "") -> List[Dict]:
    """Detect phone number patterns while avoiding common numeric false positives."""
    if not text or not any(ch.isdigit() for ch in text):
        return []

    hint = column_hint.lower()
    is_phone_col = any(tok in hint for tok in PHONE_HEADER_HINTS)

    candidates: List[Dict] = []
    occupied: List[tuple[int, int]] = []

    for idx, pattern in enumerate(PHONE_PATTERNS):
        has_formatting = idx < 3
        for match in pattern.finditer(text):
            start, end = match.start(1), match.end(1)
            if any(not (end <= s or start >= e) for s, e in occupied):
                continue

            value = match.group(1)
            if not _is_plausible_phone(value, has_formatting=has_formatting, column_hint=column_hint):
                continue

            occupied.append((start, end))
            confidence = 96 if (is_phone_col or has_formatting) else 86
            candidates.append(
                {
                    "category": "phone",
                    "rule_name": "International Phone" if value.startswith("+") else "Phone Number",
                    "value": value,
                    "start": start,
                    "end": end,
                    "risk_level": "Medium",
                    "confidence": confidence,
                    "should_mask": True,
                    "metadata": {"digit_count": sum(ch.isdigit() for ch in value)},
                }
            )

    return sorted(candidates, key=lambda item: item["start"])
