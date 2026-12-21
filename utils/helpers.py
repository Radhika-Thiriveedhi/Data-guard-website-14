"""Formatting helpers and ReportLab PDF privacy report generator."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


# Non-blue editorial forest & warm stone palette for PDF reports
PDF_BRAND_PINE = colors.HexColor("#1D4D3C")
PDF_INK_DARK = colors.HexColor("#1B201D")
PDF_INK_MUTED = colors.HexColor("#535B56")
PDF_PAPER_BG = colors.HexColor("#F5F2EB")
PDF_BORDER = colors.HexColor("#D8D0C2")
PDF_HIGH_RISK = colors.HexColor("#9B2C2C")
PDF_HIGH_BG = colors.HexColor("#FCEAEA")
PDF_MEDIUM_RISK = colors.HexColor("#A85814")
PDF_MEDIUM_BG = colors.HexColor("#FDF1E3")
PDF_LOW_RISK = colors.HexColor("#3F6E58")
PDF_LOW_BG = colors.HexColor("#E9F2ED")


def format_bytes(size_bytes: int) -> str:
    """Format byte size cleanly for UI display."""
    size = float(max(0, size_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size_bytes} B"


def format_timestamp(iso_str: str) -> str:
    """Format an ISO timestamp into a concise human-readable UTC string."""
    if not iso_str:
        return "—"
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %Y · %H:%M UTC")
    except ValueError:
        return iso_str


def risk_badge_class(risk_level: str) -> str:
    """Return semantic CSS badge class for a risk level."""
    normalized = (risk_level or "").lower()
    if normalized == "high":
        return "dg-badge-high"
    if normalized == "medium":
        return "dg-badge-medium"
    if normalized in {"low", "clean", "safe"}:
        return "dg-badge-low"
    return "dg-badge-neutral"


def category_label(category: str) -> str:
    """Human-readable label for a detection category."""
    mapping = {
        "email": "Email Address",
        "phone": "Phone Number",
        "id": "ID / Token",
        "keyword": "Sensitive Keyword",
        "custom": "Custom Rule",
    }
    return mapping.get((category or "").lower(), category.title())


def _risk_colors(level: str) -> tuple[colors.Color, colors.Color]:
    lowered = (level or "").lower()
    if lowered == "high":
        return PDF_HIGH_RISK, PDF_HIGH_BG
    if lowered == "medium":
        return PDF_MEDIUM_RISK, PDF_MEDIUM_BG
    return PDF_LOW_RISK, PDF_LOW_BG


def generate_pdf_report(scan: Dict[str, Any], output_path: Path) -> Path:
    """Generate a structured, non-raw-data PDF privacy screening report using ReportLab."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=0.55 * inch,
        leftMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title=f"DataGuard Privacy Report - {scan['scan_uid']}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "DGTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=18,
        textColor=colors.white,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "DGSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9.5,
        textColor=colors.HexColor("#DCE8E2"),
    )
    section_style = ParagraphStyle(
        "DGSection",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        textColor=PDF_BRAND_PINE,
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "DGBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=PDF_INK_DARK,
    )
    muted_style = ParagraphStyle(
        "DGMuted",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=PDF_INK_MUTED,
    )

    elements: List[Any] = []

    # Header Banner
    banner_table = Table(
        [
            [
                Paragraph("DataGuard Privacy Screening Report", title_style),
                Paragraph(
                    f"<b>{scan['risk_level'].upper()} RISK</b><br/>Score: {scan['risk_score']}/100",
                    ParagraphStyle(
                        "Badge",
                        parent=body_style,
                        alignment=2,
                        textColor=colors.white,
                        fontSize=10,
                    ),
                ),
            ],
            [
                Paragraph(
                    f"Scan Reference: {scan['scan_uid']} &nbsp;|&nbsp; Screened: {format_timestamp(scan['created_at'])}",
                    subtitle_style,
                ),
                "",
            ],
        ],
        colWidths=[5.1 * inch, 2.2 * inch],
    )
    banner_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), PDF_BRAND_PINE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("SPAN", (0, 1), (1, 1)),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (-1, 0), 12),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
            ]
        )
    )
    elements.append(banner_table)
    elements.append(Spacer(1, 10))

    # Metadata Grid
    meta_rows = [
        ["Document Name", scan["original_filename"], "Format / Rows", f"{scan['file_type'].upper()} · {scan['row_count']} rows/lines"],
        ["File Size", format_bytes(scan["file_size_bytes"]), "Sensitive Columns", str(scan["sensitive_columns_count"])],
        ["Total Detections", str(scan["total_findings"]), "Duplicate Values", str(scan.get("duplicate_count", 0))],
        ["Masking Mode", scan.get("mask_mode", "partial").title(), "Upload Retention", "Raw upload purged" if scan.get("upload_purged") else "Staged locally"],
    ]
    meta_table = Table(meta_rows, colWidths=[1.35 * inch, 2.3 * inch, 1.35 * inch, 2.3 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), PDF_PAPER_BG),
                ("BACKGROUND", (2, 0), (2, -1), PDF_PAPER_BG),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTNAME", (3, 0), (3, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("TEXTCOLOR", (0, 0), (-1, -1), PDF_INK_DARK),
                ("GRID", (0, 0), (-1, -1), 0.5, PDF_BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.append(meta_table)

    # Category Summary
    elements.append(Paragraph("Detection Breakdown by Category", section_style))
    cat_rows = [
        ["Emails", "Phone Numbers", "IDs & Tokens", "Keywords / Secrets", "Custom Rules"],
        [
            str(scan.get("email_count", 0)),
            str(scan.get("phone_count", 0)),
            str(scan.get("id_count", 0)),
            str(scan.get("keyword_count", 0)),
            str(scan.get("custom_count", 0)),
        ],
    ]
    cat_table = Table(cat_rows, colWidths=[1.46 * inch] * 5)
    cat_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), PDF_PAPER_BG),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("FONTSIZE", (0, 1), (-1, 1), 12),
                ("TEXTCOLOR", (0, 0), (-1, -1), PDF_INK_DARK),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, PDF_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(cat_table)

    # Column Risk Matrix
    profiles = scan.get("column_profiles", [])
    if profiles:
        elements.append(Paragraph("Column / Stream Sensitivity Analysis", section_style))
        col_rows = [["Column", "Categories", "Hits", "Exposure %", "Score", "Risk"]]
        for prof in profiles[:25]:
            cats = ", ".join(category_label(c) for c in prof.get("detected_categories", [])) or "None"
            col_rows.append(
                [
                    Paragraph(str(prof["column_name"]), body_style),
                    Paragraph(cats, body_style),
                    str(prof["findings_count"]),
                    f"{prof['exposure_pct']}%",
                    str(prof["risk_score"]),
                    prof["risk_level"],
                ]
            )
        col_table = Table(
            col_rows,
            colWidths=[1.55 * inch, 2.35 * inch, 0.65 * inch, 0.95 * inch, 0.75 * inch, 1.05 * inch],
        )
        col_style = [
            ("BACKGROUND", (0, 0), (-1, 0), PDF_BRAND_PINE),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("GRID", (0, 0), (-1, -1), 0.5, PDF_BORDER),
            ("ALIGN", (2, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
        for idx, prof in enumerate(profiles[:25], start=1):
            fg, bg = _risk_colors(prof["risk_level"])
            col_style.append(("TEXTCOLOR", (5, idx), (5, idx), fg))
            col_style.append(("BACKGROUND", (5, idx), (5, idx), bg))
            col_style.append(("FONTNAME", (5, idx), (5, idx), "Helvetica-Bold"))
        col_table.setStyle(TableStyle(col_style))
        elements.append(col_table)

    # Masked Findings Sample (No Raw Values!)
    findings = scan.get("findings", [])
    if findings:
        elements.append(Paragraph("Masked Findings Audit Log (Raw Values Redacted)", section_style))
        f_rows = [["Row", "Column", "Category", "Rule", "Risk", "Masked Value"]]
        for item in findings[:50]:
            f_rows.append(
                [
                    str(item["row_number"]),
                    Paragraph(str(item["column_name"]), body_style),
                    category_label(item["category"]),
                    Paragraph(str(item["rule_name"]), body_style),
                    item["risk_level"],
                    Paragraph(str(item["masked_value"]), body_style),
                ]
            )
        f_table = Table(
            f_rows,
            colWidths=[0.55 * inch, 1.15 * inch, 1.15 * inch, 1.65 * inch, 0.75 * inch, 2.05 * inch],
        )
        f_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), PDF_PAPER_BG),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, PDF_BORDER),
                    ("ALIGN", (0, 0), (0, -1), "CENTER"),
                    ("ALIGN", (4, 0), (4, -1), "CENTER"),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.append(f_table)
        if len(findings) > 50:
            elements.append(Spacer(1, 4))
            elements.append(
                Paragraph(
                    f"Showing the top 50 of {len(findings)} masked findings. Full findings remain inspectable in DataGuard.",
                    muted_style,
                )
            )

    # Recommendations & Security Disclaimer
    recommendations = scan.get("summary", {}).get("recommendations", [])
    if recommendations:
        elements.append(Paragraph("Recommended Actions", section_style))
        for rec in recommendations:
            elements.append(Paragraph(f"&bull; {rec}", body_style))
            elements.append(Spacer(1, 3))

    elements.append(Spacer(1, 10))
    elements.append(
        Paragraph(
            "Security & Privacy Notice: DataGuard performs deterministic local pattern screening without external AI APIs. "
            "Raw sensitive values are masked prior to storage and reporting. Pattern matching may produce false positives or miss "
            "non-standard formats; treat this report as a preventive screening aid rather than a formal compliance certification.",
            muted_style,
        )
    )

    doc.build(elements)
    return output_path


def format_byte_size(num_bytes: int) -> str:
    """Format byte size into concise B/KB/MB string."""
    size = max(0, int(num_bytes))
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"
