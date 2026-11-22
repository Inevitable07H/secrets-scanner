"""Generate a polished PDF version of the secrets/static-analysis report."""

from collections import Counter
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable,
)

SEVERITY_COLORS = {
    "critical": colors.HexColor("#7f1d1d"),
    "high": colors.HexColor("#b91c1c"),
    "medium": colors.HexColor("#b45309"),
    "low": colors.HexColor("#15803d"),
}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def _badge(severity: str) -> str:
    sev = (severity or "low").lower()
    color = SEVERITY_COLORS.get(sev, colors.grey)
    return f'<font color="{color.hexval()}"><b>{sev.upper()}</b></font>'


def write_pdf_report(reports_dir: Path, current_run: dict, diff_result: dict | None) -> Path:
    target = current_run["target_label"]
    timestamp = current_run["timestamp"]
    pdf_path = reports_dir / f"{target}_{timestamp}.pdf"

    findings = current_run["findings"]
    counts = Counter(f.get("severity", "low") for f in findings)
    by_category = Counter(f["category"] for f in findings)

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallMono", fontName="Courier", fontSize=8, textColor=colors.grey))
    styles.add(ParagraphStyle(name="Mono", fontName="Courier", fontSize=8))

    story = []
    story.append(Paragraph("Secrets &amp; Static Analysis Report", styles["Title"]))
    story.append(Paragraph(current_run["target_path"], styles["Normal"]))
    story.append(Paragraph(f"Run: {timestamp}", styles["SmallMono"]))
    story.append(Spacer(1, 16))

    summary_rows = [["Total findings", str(len(findings))]]
    for sev in SEVERITY_ORDER:
        if counts.get(sev):
            summary_rows.append([sev.capitalize(), str(counts[sev])])
    summary_rows += [
        ["Secrets (working tree)", str(by_category.get("secret", 0))],
        ["Secrets (git history)", str(by_category.get("secret-in-history", 0))],
        ["High-entropy strings", str(by_category.get("high-entropy-string", 0))],
        ["Dangerous code patterns", str(by_category.get("dangerous-pattern", 0))],
    ]
    summary_table = Table(summary_rows, colWidths=[2.8 * inch, 2 * inch])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f3f4f6")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 20))

    if diff_result:
        story.append(Paragraph(f"Changes since {diff_result['compared_against']}", styles["Heading2"]))
        story.append(HRFlowable(width="100%", color=colors.HexColor("#d1d5db")))
        story.append(Spacer(1, 8))
        diff_rows = [
            ["New findings", str(len(diff_result["new_findings"]))],
            ["Resolved findings", str(len(diff_result["resolved_findings"]))],
        ]
        diff_table = Table(diff_rows, colWidths=[2.8 * inch, 2 * inch])
        diff_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(diff_table)
        story.append(Spacer(1, 16))
        if diff_result["new_findings"]:
            story.append(Paragraph("New findings", styles["Heading3"]))
            story.append(_findings_table(diff_result["new_findings"], styles))
            story.append(Spacer(1, 16))
    else:
        story.append(Paragraph(
            "Baseline run &mdash; no previous scan to compare against.",
            ParagraphStyle(name="Italic", parent=styles["Normal"], fontName="Helvetica-Oblique"),
        ))
        story.append(Spacer(1, 16))

    secrets = [f for f in findings if f["category"] in ("secret", "secret-in-history")]
    if secrets:
        story.append(Paragraph("Secrets", styles["Heading2"]))
        story.append(HRFlowable(width="100%", color=colors.HexColor("#d1d5db")))
        story.append(Spacer(1, 8))
        story.append(_findings_table(secrets, styles))
        story.append(Spacer(1, 16))

    dangerous = [f for f in findings if f["category"] == "dangerous-pattern"]
    if dangerous:
        story.append(Paragraph("Dangerous code patterns", styles["Heading2"]))
        story.append(HRFlowable(width="100%", color=colors.HexColor("#d1d5db")))
        story.append(Spacer(1, 8))
        story.append(_findings_table(dangerous, styles))

    doc = SimpleDocTemplate(
        str(pdf_path), pagesize=letter,
        topMargin=0.75 * inch, bottomMargin=0.75 * inch,
        leftMargin=0.75 * inch, rightMargin=0.75 * inch,
        title="Secrets & Static Analysis Report",
    )
    doc.build(story)
    return pdf_path


def _findings_table(findings: list[dict], styles) -> Table:
    header = ["Severity", "Rule", "Location", "Evidence"]
    rows = [header]
    for f in findings:
        if f["category"] == "secret-in-history":
            location = f"{f.get('file', '?')} @ {f.get('commit', '?')}"
        elif f.get("line"):
            location = f"{f.get('file', '?')}:{f['line']}"
        else:
            location = f.get("file", "?")
        evidence = f.get("evidence") or f.get("description") or "-"
        rows.append([
            Paragraph(_badge(f.get("severity")), styles["Normal"]),
            Paragraph(f.get("rule", "-"), styles["Normal"]),
            Paragraph(location, styles["Mono"]),
            Paragraph(evidence[:100], styles["Mono"]),
        ])

    table = Table(rows, colWidths=[0.95 * inch, 1.55 * inch, 1.5 * inch, 2.0 * inch], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
    ]))
    return table
