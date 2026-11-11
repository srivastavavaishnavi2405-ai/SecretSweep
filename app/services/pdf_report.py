from io import BytesIO
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether
)


def generate_pdf_report(scan_data):
    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#2563eb"),
        fontSize=24,
        spaceAfter=8
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=15,
        spaceAfter=8
    )

    normal_style = styles["BodyText"]

    story = []

    # Title
    story.append(Paragraph("SecretSweep", title_style))
    story.append(Paragraph(
        "Repository Security Scan Report",
        styles["Heading3"]
    ))
    story.append(Spacer(1, 15))

    # Scan information
    story.append(Paragraph("Scan Summary", heading_style))

    summary_data = [
        ["Metric", "Result"],
        ["Generated At", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")],
        ["Files Scanned", str(scan_data.get("scanned_files", 0))],
        ["Total Findings", str(scan_data.get("total_findings", 0))],
        ["Risk Score", str(scan_data.get("risk_score", 0)) + "/100"],
        ["Risk Level", str(scan_data.get("risk_level", "SAFE"))]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[2.2 * inch, 3.5 * inch]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE")
    ]))

    story.append(summary_table)

    # Findings
    findings = scan_data.get("findings", [])

    story.append(Paragraph("Security Findings", heading_style))

    if not findings:
        story.append(Paragraph(
            "No secrets were detected in the scanned repository.",
            normal_style
        ))
    else:
        for index, finding in enumerate(findings, start=1):
            details = [
                f"<b>Finding {index}: {finding.get('type', 'Unknown')}</b>",
                f"File: {finding.get('file', 'Unknown')}",
                f"Line: {finding.get('line', 'Unknown')}",
                f"Severity: {finding.get('severity', 'Unknown')}",
                f"Masked Preview: {finding.get('preview', 'Not available')}"
            ]

            story.append(KeepTogether([
                Paragraph("<br/>".join(details), normal_style),
                Spacer(1, 10)
            ]))

    # Recommendations
    story.append(Paragraph("Security Recommendations", heading_style))

    recommendations = [
        "Remove exposed secrets from source code.",
        "Rotate any credentials that may have been exposed.",
        "Store sensitive credentials in environment variables or a secrets manager.",
        "Avoid committing secret files to version control.",
        "Run regular security scans on your repositories."
    ]

    for recommendation in recommendations:
        story.append(Paragraph(
            f"&bull; {recommendation}",
            normal_style
        ))
        story.append(Spacer(1, 5))

    doc.build(story)

    buffer.seek(0)
    return buffer