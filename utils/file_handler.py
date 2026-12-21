"""Secure upload staging, retention cleanup, and masked data export builders."""

from __future__ import annotations

import csv
import io
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Tuple

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from .security import is_safe_path, sanitize_csv_cell


def save_temporary_upload(file_storage: FileStorage, upload_dir: Path) -> Tuple[Path, str]:
    """Persist an uploaded file under a randomized safe filename inside upload_dir."""
    upload_dir.mkdir(parents=True, exist_ok=True)
    safe_original = secure_filename(Path(file_storage.filename or "upload.txt").name)
    if not safe_original:
        safe_original = "upload.txt"
    staged_name = f"{uuid.uuid4().hex}_{safe_original}"
    destination = upload_dir / staged_name
    if not is_safe_path(upload_dir, destination):
        raise ValueError("Resolved upload path escapes staging directory.")
    file_storage.save(str(destination))
    return destination, Path(file_storage.filename or safe_original).name


def purge_upload_file(file_path: Path, upload_dir: Path) -> bool:
    """Safely remove a temporary uploaded file inside upload_dir."""
    if not file_path or not is_safe_path(upload_dir, file_path):
        return False
    try:
        if file_path.exists() and file_path.is_file():
            file_path.unlink()
            return True
    except OSError:
        return False
    return False


def purge_stale_uploads(upload_dir: Path, max_age_minutes: int = 15) -> int:
    """Delete any orphaned staged uploads older than max_age_minutes."""
    if not upload_dir.exists():
        return 0
    cutoff = time.time() - (max_age_minutes * 60)
    removed = 0
    for item in upload_dir.iterdir():
        if item.name == ".gitkeep" or not item.is_file():
            continue
        try:
            if item.stat().st_mtime < cutoff:
                item.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def build_masked_csv_bytes(scan: Dict[str, Any]) -> bytes:
    """Serialize masked CSV rows into a downloadable UTF-8 CSV document."""
    preview = scan.get("masked_preview", {})
    headers = preview.get("headers", [])
    rows = preview.get("rows", [])

    output = io.StringIO()
    writer = csv.writer(output)
    if headers:
        writer.writerow([sanitize_csv_cell(str(h)) for h in headers])
    for row in rows:
        cells = row.get("cells", {})
        writer.writerow([sanitize_csv_cell(str(cells.get(h, ""))) for h in headers])
    return output.getvalue().encode("utf-8-sig")


def build_masked_txt_bytes(scan: Dict[str, Any]) -> bytes:
    """Serialize masked TXT lines into a downloadable UTF-8 text document."""
    preview = scan.get("masked_preview", {})
    rows = preview.get("rows", [])
    lines = [str(row.get("cells", {}).get("Content", "")) for row in rows]
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
