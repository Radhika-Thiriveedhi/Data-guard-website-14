"""Coordinated multi-detector scanner for CSV tables and TXT documents."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional

from .data_masker import (
    build_context_excerpt,
    fingerprint_value,
    mask_text_spans,
    mask_value,
)
from .email_detector import detect_emails
from .file_reader import FileContent
from .id_detector import detect_ids
from .keyword_detector import detect_keywords
from .phone_detector import detect_phones


DEFAULT_SCAN_SETTINGS = {
    "detect_emails": True,
    "detect_phones": True,
    "detect_ids": True,
    "detect_keywords": True,
    "detect_custom": True,
}


def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return not (a_end <= b_start or a_start >= b_end)


def _merge_cell_detections(
    text: str,
    column_hint: str,
    settings: Dict[str, bool],
    custom_rules: Optional[List[Dict]],
) -> List[Dict]:
    """Run enabled detectors in priority order and suppress overlapping lower-priority hits."""
    detections: List[Dict] = []
    occupied: List[tuple[int, int]] = []

    def _accept(candidates: List[Dict]) -> None:
        for item in candidates:
            s, e = item["start"], item["end"]
            if any(_spans_overlap(s, e, os, oe) for os, oe in occupied):
                continue
            occupied.append((s, e))
            detections.append(item)

    # Highest specificity first: IDs/tokens/custom -> Emails -> Phones -> Keywords
    if settings.get("detect_ids", True) or settings.get("detect_custom", True):
        active_custom = custom_rules if settings.get("detect_custom", True) else []
        if settings.get("detect_ids", True):
            _accept(detect_ids(text, column_hint=column_hint, custom_rules=active_custom))
        elif active_custom:
            # Evaluate custom rules only when built-in IDs are toggled off
            from .id_detector import BUILTIN_ID_PATTERNS  # noqa: F401
            import re

            custom_only: List[Dict] = []
            for rule in active_custom:
                if not rule.get("is_active", 1):
                    continue
                try:
                    compiled = re.compile(rule.get("pattern", ""))
                except re.error:
                    continue
                for m in compiled.finditer(text):
                    if m.end() > m.start():
                        custom_only.append(
                            {
                                "category": "custom",
                                "rule_name": rule.get("name", "Custom Rule"),
                                "value": m.group(0),
                                "start": m.start(),
                                "end": m.end(),
                                "risk_level": rule.get("risk_level", "High"),
                                "confidence": 90,
                                "should_mask": True,
                                "metadata": {"custom_rule_id": rule.get("id")},
                            }
                        )
            _accept(custom_only)

    if settings.get("detect_emails", True):
        _accept(detect_emails(text, column_hint=column_hint))

    if settings.get("detect_phones", True):
        _accept(detect_phones(text, column_hint=column_hint))

    if settings.get("detect_keywords", True):
        _accept(detect_keywords(text, column_hint=column_hint))

    return sorted(detections, key=lambda d: d["start"])


def _build_before_footprint(text: str, spans: List[Dict]) -> str:
    """Build a privacy-safe 'before' representation showing exposure markers without raw PII."""
    if not text or not spans:
        return text
    ordered = sorted(spans, key=lambda s: s["start"])
    chunks: List[str] = []
    cursor = 0
    for span in ordered:
        start, end = span["start"], span["end"]
        if start < cursor:
            continue
        chunks.append(text[cursor:start])
        category = span["category"].upper()
        length = end - start
        if span.get("should_mask", True):
            chunks.append(f"[EXPOSED {category} · {length}ch]")
        else:
            chunks.append(f"[FLAGGED TERM: {text[start:end]}]")
        cursor = end
    chunks.append(text[cursor:])
    return "".join(chunks)


def _highest_risk(levels: List[str]) -> str:
    if "High" in levels:
        return "High"
    if "Medium" in levels:
        return "Medium"
    if "Low" in levels:
        return "Low"
    return "Safe"


def scan_file_content(
    content: FileContent,
    settings: Optional[Dict[str, bool]] = None,
    custom_rules: Optional[List[Dict]] = None,
    mask_mode: str = "partial",
    hash_pepper: str = "dataguard-local",
    max_preview_rows: int = 2500,
) -> Dict[str, Any]:
    """Scan all cells or lines, mask sensitive spans, and collect safe findings."""
    active_settings = {**DEFAULT_SCAN_SETTINGS, **(settings or {})}
    findings: List[Dict[str, Any]] = []
    masked_rows: List[Dict[str, Any]] = []
    heatmap_matrix: List[Dict[str, Any]] = []
    hash_counts: Counter[str] = Counter()

    scan_headers = (
        content.headers
        if content.file_type == "csv"
        else ["Content"]
    )

    for row_idx, row in enumerate(content.rows, start=1):
        row_risks: List[str] = []
        masked_cells: Dict[str, str] = {}
        before_cells: Dict[str, str] = {}
        cell_meta: Dict[str, Dict[str, Any]] = {}

        for col_name in scan_headers:
            raw_cell = row.get(col_name, "")
            if not raw_cell:
                masked_cells[col_name] = ""
                before_cells[col_name] = ""
                continue

            detections = _merge_cell_detections(
                raw_cell,
                column_hint=col_name if content.file_type == "csv" else "",
                settings=active_settings,
                custom_rules=custom_rules,
            )

            if not detections:
                masked_cells[col_name] = raw_cell
                before_cells[col_name] = raw_cell
                continue

            masked_cell = mask_text_spans(raw_cell, detections, mode=mask_mode)
            before_cell = _build_before_footprint(raw_cell, detections)
            masked_cells[col_name] = masked_cell
            before_cells[col_name] = before_cell

            cell_risk = _highest_risk([d["risk_level"] for d in detections])
            row_risks.append(cell_risk)
            categories = sorted({d["category"] for d in detections})
            cell_meta[col_name] = {
                "risk": cell_risk,
                "categories": categories,
                "rules": [d["rule_name"] for d in detections],
                "changed": masked_cell != raw_cell,
                "hits": len(detections),
            }

            masked_excerpt = build_context_excerpt(masked_cell)

            for det in detections:
                raw_val = det["value"]
                masked_val = (
                    mask_value(raw_val, det["category"], mode=mask_mode)
                    if det.get("should_mask", True)
                    else det["value"]
                )
                val_hash = fingerprint_value(
                    f"{det['category']}:{raw_val}",
                    pepper=hash_pepper,
                )
                # Count duplicates only for actual sensitive values (not static labels)
                if det.get("should_mask", True):
                    hash_counts[val_hash] += 1

                findings.append(
                    {
                        "category": det["category"],
                        "rule_name": det["rule_name"],
                        "risk_level": det["risk_level"],
                        "confidence": det["confidence"],
                        "row_number": row_idx,
                        "column_name": "Line" if content.file_type == "txt" else col_name,
                        "masked_value": masked_val,
                        "masked_context": masked_excerpt,
                        "value_hash": val_hash,
                        "should_mask": det.get("should_mask", True),
                        "is_duplicate": False,
                    }
                )

        overall_row_risk = _highest_risk(row_risks)
        if row_idx <= max_preview_rows:
            masked_rows.append(
                {
                    "row_number": row_idx,
                    "row_risk": overall_row_risk,
                    "cells": masked_cells,
                    "before_cells": before_cells,
                    "cell_meta": cell_meta,
                }
            )
        if row_risks and len(heatmap_matrix) < 120:
            heatmap_matrix.append(
                {
                    "row_number": row_idx,
                    "row_risk": overall_row_risk,
                    "cells": {
                        col: meta["risk"]
                        for col, meta in cell_meta.items()
                    },
                }
            )

    # Mark duplicate sensitive findings (never raw values)
    duplicate_finding_rows = 0
    for item in findings:
        if item["should_mask"] and hash_counts[item["value_hash"]] > 1:
            item["is_duplicate"] = True
            duplicate_finding_rows += 1

    duplicate_unique_values = sum(1 for _, count in hash_counts.items() if count > 1)

    category_counts = Counter(item["category"] for item in findings)
    counts = {
        "total_findings": len(findings),
        "email": int(category_counts.get("email", 0)),
        "phone": int(category_counts.get("phone", 0)),
        "id": int(category_counts.get("id", 0)),
        "keyword": int(category_counts.get("keyword", 0)),
        "custom": int(category_counts.get("custom", 0)),
        "duplicates": duplicate_unique_values,
        "duplicate_occurrences": duplicate_finding_rows,
    }

    return {
        "settings": active_settings,
        "headers": scan_headers,
        "findings": findings,
        "counts": counts,
        "masked_preview": {
            "file_type": content.file_type,
            "headers": scan_headers,
            "rows": masked_rows,
            "total_rows": content.row_count,
            "truncated": content.row_count > max_preview_rows,
        },
        "heatmap_rows": heatmap_matrix,
    }
