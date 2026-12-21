"""Structured government ID, payment card, API token, and custom regex detection."""

from __future__ import annotations

import re
from typing import Dict, List, Optional


def passes_luhn(number_str: str) -> bool:
    """Validate payment card digit sequences with the Luhn checksum algorithm."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


BUILTIN_ID_PATTERNS = (
    {
        "rule_name": "US Social Security Number (SSN)",
        "regex": re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        "risk_level": "High",
        "confidence": 96,
        "validator": None,
    },
    {
        "rule_name": "Payment Card Number",
        "regex": re.compile(
            r"(?<!\d)(?:4\d{3}|5[1-5]\d{2}|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720|6011|65\d{2}|3[47]\d{2})"
            r"(?:[\s\-]?\d{4}){2,3}(?:[\s\-]?\d{1,4})?(?!\d)"
        ),
        "risk_level": "High",
        "confidence": 98,
        "validator": passes_luhn,
    },
    {
        "rule_name": "PAN Tax Identifier",
        "regex": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        "risk_level": "High",
        "confidence": 92,
        "validator": None,
    },
    {
        "rule_name": "Aadhaar-Format 12-Digit ID",
        "regex": re.compile(r"(?<!\d)([2-9]\d{3}[\s\-]\d{4}[\s\-]\d{4})(?!\d)"),
        "risk_level": "High",
        "confidence": 88,
        "validator": None,
    },
    {
        "rule_name": "AWS Access Key ID",
        "regex": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "risk_level": "High",
        "confidence": 99,
        "validator": None,
    },
    {
        "rule_name": "API Secret / Access Token",
        "regex": re.compile(
            r"\b(?:sk_live_|sk_test_|pk_live_|ghp_|gho_|github_pat_|xox[baprs]-|AIza)[A-Za-z0-9_\-]{10,}\b"
        ),
        "risk_level": "High",
        "confidence": 99,
        "validator": None,
    },
    {
        "rule_name": "JWT Bearer Token",
        "regex": re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"),
        "risk_level": "High",
        "confidence": 97,
        "validator": None,
    },
    {
        "rule_name": "Labeled National / Passport ID",
        "regex": re.compile(
            r"(?i)\b(?:passport|national_id|tax_id|ssn|dl_no|permit_no|badge_no)\s*[:=]\s*([A-Z0-9\-]{5,20})\b"
        ),
        "risk_level": "High",
        "confidence": 92,
        "validator": None,
    },
)


def detect_ids(
    text: str,
    column_hint: str = "",
    custom_rules: Optional[List[Dict]] = None,
) -> List[Dict]:
    """Detect structured IDs, payment cards, tokens, and optional custom rules."""
    if not text:
        return []

    findings: List[Dict] = []
    occupied: List[tuple[int, int]] = []
    hint = column_hint.lower()

    for spec in BUILTIN_ID_PATTERNS:
        for match in spec["regex"].finditer(text):
            group_idx = 1 if match.lastindex else 0
            start, end = match.start(group_idx), match.end(group_idx)
            value = match.group(group_idx)

            validator = spec["validator"]
            if validator is not None and not validator(value):
                continue

            if any(not (end <= s or start >= e) for s, e in occupied):
                continue

            occupied.append((start, end))
            confidence = spec["confidence"]
            if any(k in hint for k in ("ssn", "pan", "aadhaar", "card", "passport", "token", "key")):
                confidence = min(99, confidence + 2)

            findings.append(
                {
                    "category": "id",
                    "rule_name": spec["rule_name"],
                    "value": value,
                    "start": start,
                    "end": end,
                    "risk_level": spec["risk_level"],
                    "confidence": confidence,
                    "should_mask": True,
                    "metadata": {},
                }
            )

    # Evaluate user-configured custom regex rules
    for rule in custom_rules or []:
        if not rule.get("is_active", 1):
            continue
        pattern_text = rule.get("pattern", "").strip()
        if not pattern_text:
            continue
        try:
            compiled = re.compile(pattern_text)
        except re.error:
            continue

        for match in compiled.finditer(text):
            start, end = match.start(), match.end()
            if end <= start:
                continue
            if any(not (end <= s or start >= e) for s, e in occupied):
                continue

            occupied.append((start, end))
            findings.append(
                {
                    "category": "custom",
                    "rule_name": rule.get("name", "Custom Rule"),
                    "value": match.group(0),
                    "start": start,
                    "end": end,
                    "risk_level": rule.get("risk_level", "High"),
                    "confidence": 90,
                    "should_mask": True,
                    "metadata": {"custom_rule_id": rule.get("id")},
                }
            )

    return sorted(findings, key=lambda item: item["start"])
