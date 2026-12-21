"""Input validation for uploaded files and custom regex detection rules."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, Tuple

from werkzeug.datastructures import FileStorage


BINARY_MAGIC_SIGNATURES = (
    b"%PDF-",
    b"PK\x03\x04",
    b"\x7fELF",
    b"MZ",
    b"\x89PNG",
    b"\xff\xd8\xff",
)


def validate_uploaded_file(
    file_storage: FileStorage | None,
    allowed_extensions: Iterable[str],
    max_bytes: int,
) -> Tuple[bool, str, str]:
    """Validate uploaded CSV/TXT file presence, extension, size, and text safety."""
    if file_storage is None or not file_storage.filename:
        return False, "Please select a CSV or TXT file to scan.", ""

    original_name = Path(file_storage.filename).name
    if "." not in original_name:
        return False, "Uploaded file must include a .csv or .txt extension.", ""

    ext = original_name.rsplit(".", 1)[1].lower()
    allowed = {e.lower() for e in allowed_extensions}
    if ext not in allowed:
        return (
            False,
            f"Unsupported file extension '.{ext}'. Only .csv and .txt files are accepted.",
            "",
        )

    stream = file_storage.stream
    current_pos = stream.tell()
    stream.seek(0, 2)
    size_bytes = stream.tell()
    stream.seek(0)

    if size_bytes <= 0:
        stream.seek(current_pos)
        return False, "The uploaded file is empty.", ""

    if size_bytes > max_bytes:
        limit_mb = round(max_bytes / (1024 * 1024), 1)
        stream.seek(current_pos)
        return (
            False,
            f"File exceeds the maximum allowed size of {limit_mb} MB.",
            "",
        )

    sample = stream.read(4096)
    stream.seek(0)

    if b"\x00" in sample or any(sample.startswith(sig) for sig in BINARY_MAGIC_SIGNATURES):
        return (
            False,
            "Binary or archive content detected. Upload plain-text CSV or TXT files only.",
            "",
        )

    return True, "", ext


def validate_custom_rule_input(
    name: str,
    pattern: str,
    risk_level: str,
) -> Tuple[bool, str]:
    """Validate user-submitted custom regex detection rules safely."""
    clean_name = (name or "").strip()
    clean_pattern = (pattern or "").strip()
    clean_risk = (risk_level or "High").strip().capitalize()

    if len(clean_name) < 2 or len(clean_name) > 64:
        return False, "Rule name must be between 2 and 64 characters."

    if not clean_pattern or len(clean_pattern) > 220:
        return False, "Regex pattern must be between 1 and 220 characters."

    if clean_risk not in {"High", "Medium", "Low"}:
        return False, "Risk level must be High, Medium, or Low."

    try:
        compiled = re.compile(clean_pattern)
    except re.error as exc:
        return False, f"Invalid regular expression: {exc}"

    if compiled.match("") is not None:
        return False, "Regex pattern must not match empty strings (avoid broad wildcards like .*)."

    return True, ""
