"""Email address detection module."""

from __future__ import annotations

import re
from typing import Dict, List


EMAIL_REGEX = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@"
    r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+)"
    r"(?![A-Za-z0-9._%+\-])"
)

ASSET_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "woff", "woff2"
}
PUBLIC_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "proton.me", "protonmail.com"
}


def detect_emails(text: str, column_hint: str = "") -> List[Dict]:
    """Find email addresses in a string and assign contextual risk metadata."""
    if not text or "@" not in text:
        return []

    findings: List[Dict] = []
    hint_lower = column_hint.lower()
    is_email_col = any(tok in hint_lower for tok in ("email", "e-mail", "mail", "contact"))

    for match in EMAIL_REGEX.finditer(text):
        candidate = match.group(1)
        domain = candidate.split("@", 1)[1].lower()
        tld = domain.rsplit(".", 1)[-1]
        if len(tld) < 2 or tld.isdigit() or tld in ASSET_EXTENSIONS:
            continue

        confidence = 97 if is_email_col else 94
        findings.append(
            {
                "category": "email",
                "rule_name": "Personal Webmail" if domain in PUBLIC_EMAIL_DOMAINS else "Email Address",
                "value": candidate,
                "start": match.start(1),
                "end": match.end(1),
                "risk_level": "Medium",
                "confidence": confidence,
                "should_mask": True,
                "metadata": {"domain": domain},
            }
        )
    return findings
