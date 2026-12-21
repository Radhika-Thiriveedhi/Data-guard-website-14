"""Security controls: path containment, CSRF protection, CSV safety, and HTTP headers."""

from __future__ import annotations

import hmac
import re
import secrets
from pathlib import Path
from typing import Optional

from flask import Response, session


FORMULA_PREFIX_RE = re.compile(r"^[=@\t\r]|^[+-](?!\d)")


def is_safe_path(base_dir: Path, target_path: Path) -> bool:
    """Verify that target_path resolves strictly inside base_dir."""
    try:
        base_resolved = base_dir.resolve()
        target_resolved = target_path.resolve()
        target_resolved.relative_to(base_resolved)
        return True
    except (OSError, ValueError):
        return False


def safe_join_directory(base_dir: Path, filename: str) -> Path:
    """Resolve a filename safely within base_dir, raising ValueError on traversal."""
    candidate = base_dir / Path(filename).name
    if not is_safe_path(base_dir, candidate):
        raise ValueError("Unsafe file path rejected.")
    return candidate


def sanitize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula payloads without altering safe phone prefixes."""
    if not value:
        return value
    if FORMULA_PREFIX_RE.match(value):
        return f"'{value}"
    return value


def generate_csrf_token() -> str:
    """Retrieve or generate a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(submitted_token: Optional[str]) -> bool:
    """Compare submitted CSRF token in constant time."""
    expected = session.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(str(expected), str(submitted_token))


def apply_security_headers(response: Response) -> Response:
    """Attach defensive HTTP headers to every response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), camera=(), microphone=()"
    )
    return response

from urllib.parse import urlparse


def is_safe_redirect_url(target: str) -> bool:
    """Validate that a redirect target stays strictly relative on the local origin."""
    cleaned = (target or "").strip()
    if not cleaned or cleaned.startswith("//") or "\\" in cleaned:
        return False
    parsed = urlparse(cleaned)
    return not parsed.scheme and not parsed.netloc and cleaned.startswith("/")


def audit_environment_config(config_obj) -> dict:
    """Inspect runtime Flask configuration flags for hardening readiness."""
    secret = str(config_obj.get("SECRET_KEY", ""))
    weak_secret = len(secret) < 16 or "not-for-production" in secret or "dev" in secret.lower()
    return {
        "csrf_enabled": bool(config_obj.get("CSRF_ENABLED", False)),
        "testing": bool(config_obj.get("TESTING", False)),
        "debug": bool(config_obj.get("DEBUG", False)),
        "max_content_mb": round(int(config_obj.get("MAX_CONTENT_LENGTH", 0)) / (1024 * 1024), 2),
        "weak_secret_warning": weak_secret,
    }
