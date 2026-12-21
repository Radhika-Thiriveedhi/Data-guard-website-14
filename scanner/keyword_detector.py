"""Suspicious keyword and inline credential assignment detector."""

from __future__ import annotations

import re
from typing import Dict, List


CREDENTIAL_ASSIGNMENT_REGEX = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|"
    r"client_secret|private_key|refresh_token|bearer_token|pin_code|cvv)\s*[:=]\s*([^\s,;'\"]{3,})"
)

HIGH_RISK_KEYWORDS = {
    "password", "passwd", "secret", "private_key", "api_key", "apikey",
    "access_token", "auth_token", "client_secret", "cvv", "cvc",
    "bank_account", "routing_number", "confidential", "restricted",
}

MEDIUM_RISK_KEYWORDS = {
    "salary", "compensation", "iban", "ifsc", "dob", "date_of_birth",
    "tax_id", "ssn", "social_security", "aadhaar", "passport", "internal_only",
}

ALL_KEYWORDS = sorted(HIGH_RISK_KEYWORDS | MEDIUM_RISK_KEYWORDS, key=len, reverse=True)
KEYWORD_REGEX = re.compile(
    r"(?i)\b(" + "|".join(re.escape(term) for term in ALL_KEYWORDS) + r")\b"
)


def detect_keywords(text: str, column_hint: str = "") -> List[Dict]:
    """Detect inline credential assignments and sensitive terminology."""
    if not text:
        return []

    findings: List[Dict] = []
    occupied: List[tuple[int, int]] = []

    # First check explicit key=value or key: value secrets so the secret value gets masked
    for match in CREDENTIAL_ASSIGNMENT_REGEX.finditer(text):
        start, end = match.start(0), match.end(0)
        key_name = match.group(1).lower()
        occupied.append((start, end))
        findings.append(
            {
                "category": "keyword",
                "rule_name": f"Inline Secret ({key_name})",
                "value": match.group(0),
                "start": start,
                "end": end,
                "risk_level": "High",
                "confidence": 95,
                "should_mask": True,
                "metadata": {"keyword": key_name, "has_assignment": True},
            }
        )

    # Then flag standalone sensitive terms (non-masking highlight indicators)
    for match in KEYWORD_REGEX.finditer(text):
        start, end = match.start(1), match.end(1)
        if any(not (end <= s or start >= e) for s, e in occupied):
            continue

        term = match.group(1).lower()
        risk = "High" if term in HIGH_RISK_KEYWORDS else "Medium"
        occupied.append((start, end))
        findings.append(
            {
                "category": "keyword",
                "rule_name": f"Sensitive Keyword ({term})",
                "value": match.group(1),
                "start": start,
                "end": end,
                "risk_level": risk,
                "confidence": 82,
                "should_mask": False,
                "metadata": {"keyword": term, "has_assignment": False},
            }
        )

    return sorted(findings, key=lambda item: item["start"])
