"""CSV and TXT file ingestion using pandas and resilient encoding fallback."""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import pandas as pd


SUPPORTED_ENCODINGS = ("utf-8-sig", "utf-8", "cp1252", "latin-1")


@dataclass
class FileContent:
    """Normalized representation of an uploaded CSV or TXT file."""

    file_type: str
    headers: List[str]
    rows: List[Dict[str, str]]
    raw_lines: List[str]
    row_count: int
    column_count: int
    encoding: str
    delimiter: str = ","
    warnings: List[str] = field(default_factory=list)


def _decode_bytes(raw_bytes: bytes) -> tuple[str, str]:
    """Decode text bytes trying UTF-8 before legacy single-byte encodings."""
    for encoding in SUPPORTED_ENCODINGS:
        try:
            return raw_bytes.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    return raw_bytes.decode("latin-1", errors="replace"), "latin-1"


def _detect_delimiter(sample_text: str) -> str:
    """Detect common CSV delimiter while defaulting safely to comma."""
    first_lines = "\n".join(sample_text.splitlines()[:10])
    if not first_lines.strip():
        return ","
    try:
        dialect = csv.Sniffer().sniff(first_lines, delimiters=",;\t|")
        return dialect.delimiter
    except csv.Error:
        return ","


def read_uploaded_file(
    file_path: Path | str,
    file_type: Optional[str] = None,
    max_rows: int = 25000,
) -> FileContent:
    """Read a CSV or TXT file into normalized tabular or line-based records."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Uploaded file not found: {path.name}")

    raw_bytes = path.read_bytes()
    if not raw_bytes.strip():
        raise ValueError("The uploaded file is empty and contains no scannable content.")

    if b"\x00" in raw_bytes[:4096]:
        raise ValueError("Binary content detected. Only plain-text CSV and TXT files are allowed.")

    detected_type = (file_type or path.suffix.lstrip(".")).lower()
    if detected_type not in {"csv", "txt"}:
        raise ValueError(f"Unsupported file type: {detected_type}")

    decoded_text, encoding = _decode_bytes(raw_bytes)
    warnings: List[str] = []

    if detected_type == "csv":
        delimiter = _detect_delimiter(decoded_text)
        try:
            df = pd.read_csv(
                path,
                sep=delimiter,
                dtype=str,
                keep_default_na=False,
                encoding=encoding,
                on_bad_lines="warn",
                nrows=max_rows,
            )
        except Exception as exc:
            # Fallback to Python's forgiving csv module if pandas hits irregular rows
            warnings.append(f"Used resilient CSV parser fallback ({type(exc).__name__}).")
            reader = csv.reader(decoded_text.splitlines(), delimiter=delimiter)
            parsed = [row for row in reader if any(cell.strip() for cell in row)]
            if not parsed:
                raise ValueError("The CSV file contains no readable rows.") from exc
            headers = [
                cell.strip() or f"column_{idx + 1}" for idx, cell in enumerate(parsed[0])
            ]
            data_rows = parsed[1: max_rows + 1]
            rows = []
            for row in data_rows:
                padded = list(row) + [""] * max(0, len(headers) - len(row))
                rows.append({headers[i]: padded[i] for i in range(len(headers))})
            return FileContent(
                file_type="csv",
                headers=headers,
                rows=rows,
                raw_lines=[],
                row_count=len(rows),
                column_count=len(headers),
                encoding=encoding,
                delimiter=delimiter,
                warnings=warnings,
            )

        df.columns = [
            str(col).strip() or f"column_{idx + 1}"
            for idx, col in enumerate(df.columns)
        ]
        # Disambiguate duplicate column headers cleanly
        seen: Dict[str, int] = {}
        unique_headers: List[str] = []
        for col in df.columns:
            count = seen.get(col, 0)
            unique_headers.append(col if count == 0 else f"{col}_{count + 1}")
            seen[col] = count + 1
        df.columns = unique_headers

        rows = df.to_dict(orient="records")
        total_lines_in_file = max(0, len(decoded_text.splitlines()) - 1)
        if total_lines_in_file > max_rows:
            warnings.append(f"Scan capped at the first {max_rows:,} rows for responsive processing.")

        return FileContent(
            file_type="csv",
            headers=list(df.columns),
            rows=[{k: str(v) for k, v in row.items()} for row in rows],
            raw_lines=[],
            row_count=len(rows),
            column_count=len(df.columns),
            encoding=encoding,
            delimiter=delimiter,
            warnings=warnings,
        )

    # Plain-text TXT handling
    all_lines = decoded_text.splitlines()
    if len(all_lines) > max_rows:
        warnings.append(f"Scan capped at the first {max_rows:,} lines for responsive processing.")
        all_lines = all_lines[:max_rows]

    rows = [
        {"Line": str(idx + 1), "Content": line}
        for idx, line in enumerate(all_lines)
    ]
    return FileContent(
        file_type="txt",
        headers=["Line", "Content"],
        rows=rows,
        raw_lines=all_lines,
        row_count=len(all_lines),
        column_count=1,
        encoding=encoding,
        delimiter="",
        warnings=warnings,
    )
