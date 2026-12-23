"""PDF and formula-safe CSV report generation for PayThread Guard."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from core.risk_engine import PROTOTYPE_DISCLAIMER
from utils.masking import sanitize_csv_cell
from utils.validators import format_minor_units

BRAND_NAVY = colors.HexColor("#0B1220")
BRAND_CARD = colors.HexColor("#172235")
BRAND_TEAL = colors.HexColor("#14B8A6")
BRAND_TEXT = colors.HexColor("#1E293B")
BRAND_MUTED = colors.HexColor("#64748B")
COLOR_LOW = colors.HexColor("#16A34A")
COLOR_MED = colors.HexColor("#D97706")
COLOR_HIGH = colors.HexColor("#DC2626")


def _risk_color(category: str) -> colors.Color:
    if category == "High Risk":
        return COLOR_HIGH
    if category == "Medium Risk":
        return COLOR_MED
    return COLOR_LOW


def generate_analysis_pdf(detail: Dict[str, Any]) -> bytes:
    """Generate a professional ReportLab PDF report with masked account identifiers only."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"PayThread Guard Report #{detail.get('analysis_id', 'LIVE')}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "PTGTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.white,
        spaceAfter=2,
    )
    sub_style = ParagraphStyle(
        "PTGSub",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#94A3B8"),
    )
    section_style = ParagraphStyle(
        "PTGSection",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=BRAND_NAVY,
        spaceBefore=12,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "PTGBody",
        parent=styles["Normal"],
        fontSize=9,
        textColor=BRAND_TEXT,
        leading=13,
    )
    small_style = ParagraphStyle(
        "PTGSmall",
        parent=styles["Normal"],
        fontSize=8,
        textColor=BRAND_MUTED,
        leading=11,
    )

    story: List[Any] = []
    report_id = f"PTG-RPT-{detail.get('analysis_id', 'PREVIEW')}"
    gen_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    risk_score = int(detail.get("risk_score", 0))
    risk_cat = str(detail.get("risk_category", "Low Risk"))

    # Header banner
    banner = Table(
        [
            [
                Paragraph("PayThread Guard", title_style),
                Paragraph(
                    f"<b>Report ID:</b> {report_id}<br/><b>Generated:</b> {gen_date}",
                    ParagraphStyle("HdrR", parent=sub_style, alignment=2, textColor=colors.white),
                ),
            ],
            [
                Paragraph("Payment Diversion Analysis Report — Trust the conversation. Verify the transaction.", sub_style),
                Paragraph(
                    f"<b>Risk: {risk_score}/100 ({risk_cat})</b>",
                    ParagraphStyle("HdrBadge", parent=sub_style, alignment=2, textColor=BRAND_TEAL),
                ),
            ],
        ],
        colWidths=[118 * mm, 60 * mm],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), BRAND_NAVY),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, 0), 10),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 10),
                ("LINEBELOW", (0, -1), (-1, -1), 2.5, BRAND_TEAL),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 8))

    # Summary metadata table
    story.append(Paragraph("1. Analysis Summary", section_style))
    amt_str = format_minor_units(detail.get("payment_amount_minor_units"), detail.get("currency") or "INR")
    summary_rows = [
        ["Vendor", str(detail.get("vendor_name") or "Unknown / Unverified Vendor"), "Invoice Number", str(detail.get("invoice_number") or "Not Provided")],
        ["Thread Subject", str(detail.get("thread_subject") or "(No Subject)")[:55], "Payment Amount", amt_str],
        ["Risk Score", f"{risk_score} / 100", "Risk Category", risk_cat],
        ["Verification Required", "YES — Mandatory" if detail.get("verification_required") else "Routine Review", "Verification Status", str(detail.get("verification_status") or "Not Requested")],
        ["Processing Time", f"{float(detail.get('processing_time_ms', 0)):.1f} ms", "Algorithm Version", str(detail.get("algorithm_version") or "1.0.0")],
    ]
    st_tbl = Table(summary_rows, colWidths=[34 * mm, 55 * mm, 36 * mm, 53 * mm])
    st_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F1F5F9")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("TEXTCOLOR", (3, 2), (3, 2), _risk_color(risk_cat)),
                ("FONTNAME", (3, 2), (3, 2), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(st_tbl)

    # Recommended Action
    story.append(Paragraph("2. Recommended Action", section_style))
    rec_tbl = Table([[Paragraph(str(detail.get("recommendation") or ""), body_style)]], colWidths=[178 * mm])
    rec_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F0FDFA")),
                ("BOX", (0, 0), (-1, -1), 1, BRAND_TEAL),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(rec_tbl)

    # Detected Indicators
    story.append(Paragraph("3. Detected Risk Indicators & Evidence", section_style))
    indicators = detail.get("indicators") or []
    if indicators:
        ind_rows = [["Indicator", "Points", "Explanation & Masked Evidence"]]
        for ind in indicators:
            pts = f"+{ind.get('score_contribution', 0)}" if not ind.get("is_supplementary") else "Info"
            ev = f"<b>{ind.get('explanation', '')}</b><br/>{ind.get('masked_evidence', '')}"
            ind_rows.append(
                [
                    Paragraph(str(ind.get("indicator_type", "")), body_style),
                    pts,
                    Paragraph(ev, small_style),
                ]
            )
        ind_tbl = Table(ind_rows, colWidths=[46 * mm, 18 * mm, 114 * mm], repeatRows=1)
        ind_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), BRAND_NAVY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("ALIGN", (1, 0), (1, -1), "CENTER"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ind_tbl)
    else:
        story.append(Paragraph("No suspicious risk indicators were triggered for this analysis.", body_style))

    # Payment Fingerprint Comparison (masked!)
    story.append(Paragraph("4. Payment Fingerprint Comparison (Masked)", section_style))
    comp = detail.get("comparison_snapshot") or []
    if comp:
        c_rows = [["Field", "Verified Vendor Record", "Previous Email", "Latest Email", "Status"]]
        for r in comp:
            c_rows.append(
                [
                    str(r.get("field", "")),
                    str(r.get("verified", "")),
                    str(r.get("previous", "—")),
                    str(r.get("latest", "")),
                    str(r.get("status", "")),
                ]
            )
        c_tbl = Table(c_rows, colWidths=[34 * mm, 42 * mm, 38 * mm, 42 * mm, 22 * mm], repeatRows=1)
        style_cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), BRAND_CARD),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]
        for idx, r in enumerate(comp, start=1):
            st = r.get("status")
            col = COLOR_LOW if st == "Match" else COLOR_HIGH if st == "Mismatch" else COLOR_MED
            style_cmds.append(("TEXTCOLOR", (4, idx), (4, idx), col))
            style_cmds.append(("FONTNAME", (4, idx), (4, idx), "Helvetica-Bold"))
        c_tbl.setStyle(TableStyle(style_cmds))
        story.append(c_tbl)

    # Disclaimer footer
    story.append(Spacer(1, 14))
    disc_tbl = Table(
        [
            [
                Paragraph(
                    f"<b>Prototype Notice & Limitations:</b> {PROTOTYPE_DISCLAIMER} "
                    "Bank account numbers are masked for privacy. Internal workflow approval does not execute any real financial transfer.",
                    small_style,
                )
            ]
        ],
        colWidths=[178 * mm],
    )
    disc_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(disc_tbl)

    doc.build(story)
    return buf.getvalue()


def generate_analyses_csv(rows: List[Dict[str, Any]]) -> bytes:
    """Export analysis summary rows to UTF-8 CSV protected against formula injection."""
    buf = io.StringIO()
    headers = [
        "Analysis ID",
        "Date",
        "Vendor",
        "Subject",
        "Invoice Number",
        "Payment Amount",
        "Risk Score",
        "Risk Category",
        "Verification Required",
        "Verification Status",
        "Analyzed By",
    ]
    writer = csv.writer(buf)
    writer.writerow(headers)
    for r in rows:
        amt = format_minor_units(r.get("payment_amount_minor_units"), r.get("currency") or "INR")
        writer.writerow(
            [
                sanitize_csv_cell(r.get("analysis_id")),
                sanitize_csv_cell(str(r.get("created_at") or "")[:19].replace("T", " ")),
                sanitize_csv_cell(r.get("vendor_name")),
                sanitize_csv_cell(r.get("thread_subject")),
                sanitize_csv_cell(r.get("invoice_number") or ""),
                sanitize_csv_cell(amt),
                sanitize_csv_cell(r.get("risk_score")),
                sanitize_csv_cell(r.get("risk_category")),
                sanitize_csv_cell("Yes" if r.get("verification_required") else "No"),
                sanitize_csv_cell(r.get("verification_status")),
                sanitize_csv_cell(r.get("analyzed_by_name")),
            ]
        )
    return buf.getvalue().encode("utf-8-sig")
