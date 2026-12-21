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
