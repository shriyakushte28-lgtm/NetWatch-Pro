
import json
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)


RECOMMENDATIONS = {
    "Possible Port Scan": (
        "Review the source IP, investigate the scanning activity, "
        "and restrict unnecessary network access where appropriate."
    ),
    "Unusually Long DNS Query": (
        "Investigate the queried domain, review DNS logs, "
        "and check for suspicious or unusually encoded DNS requests."
    ),
    "High DNS Query Volume": (
        "Review DNS query patterns, investigate the source device, "
        "and check for automated or suspicious DNS activity."
    ),
    "Multiple Destination Connections": (
        "Investigate the source device and review its connection "
        "history to determine whether the activity is expected."
    ),
    "High Connection Volume": (
        "Review traffic volume and destination details. "
        "Determine whether the activity is legitimate or unusual."
    ),
}


def safe_text(value):
    """Escape text before inserting it into a PDF paragraph."""
    return escape(str(value if value is not None else "N/A"))


def create_pdf_report(analysis, alerts):
    """
    Generate a PDF security assessment report.

    Args:
        analysis: Dictionary containing historical analysis information.
        alerts: List of alerts associated with that analysis.

    Returns:
        PDF file as bytes.
    """

    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=22,
        textColor=colors.HexColor("#831843"),
        alignment=TA_CENTER,
        spaceAfter=8,
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#831843"),
        spaceBefore=14,
        spaceAfter=8,
    )

    body_style = styles["BodyText"]

    small_style = ParagraphStyle(
        "SmallText",
        parent=body_style,
        fontSize=8,
        leading=11,
        wordWrap="CJK",
    )

    story = []

    # Title
    story.append(Paragraph("NetWatch Pro", title_style))
    story.append(
        Paragraph("Network Security Assessment Report", styles["Heading2"])
    )
    story.append(Spacer(1, 12))

    # Executive Summary
    story.append(Paragraph("1. Executive Summary", heading_style))

    high_count = sum(
        1 for alert in alerts
        if alert.get("severity") == "High"
    )
    medium_count = sum(
        1 for alert in alerts
        if alert.get("severity") == "Medium"
    )
    low_count = sum(
        1 for alert in alerts
        if alert.get("severity") == "Low"
    )

    total_risk = sum(
        int(alert.get("risk_score", 0))
        for alert in alerts
    )

    average_risk = (
        round(total_risk / len(alerts), 2)
        if alerts else 0
    )

    summary_data = [
        ["Analysis ID", str(analysis["id"])],
        ["PCAP File", str(analysis["file_name"])],
        ["Analysis Date (UTC)", str(analysis["analyzed_at"])],
        ["Packets Analyzed", str(analysis["packet_count"])],
        ["Total Security Alerts", str(len(alerts))],
        ["High Severity", str(high_count)],
        ["Medium Severity", str(medium_count)],
        ["Low Severity", str(low_count)],
        ["Total Risk Points", str(total_risk)],
        ["Average Risk Score", f"{average_risk}/100"],
    ]

    summary_table = Table(
        summary_data,
        colWidths=[55 * mm, 110 * mm],
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#FCE7F3")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#831843")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#F9A8D4")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))

    story.append(summary_table)

    # Risk Assessment
    story.append(Paragraph("2. Risk Assessment", heading_style))

    story.append(Paragraph(
        f"High: {high_count} | Medium: {medium_count} | "
        f"Low: {low_count}",
        body_style,
    ))

    story.append(Paragraph(
        f"Total risk points: {total_risk}. "
        f"Average alert risk score: {average_risk}/100.",
        body_style,
    ))

    # Security Findings
    story.append(Paragraph("3. Security Findings", heading_style))

    if not alerts:
        story.append(Paragraph(
            "No security alerts were generated for this analysis.",
            body_style,
        ))

    for index, alert in enumerate(alerts, start=1):
        story.append(Paragraph(
            f"{index}. {safe_text(alert.get('alert_type'))}",
            styles["Heading3"],
        ))

        finding_data = [
            ["Alert ID", safe_text(alert.get("alert_id"))],
            ["Severity", safe_text(alert.get("severity"))],
            ["Risk Score", f"{safe_text(alert.get('risk_score'))}/100"],
            ["Risk Level", safe_text(alert.get("risk_level"))],
            ["Source IP", safe_text(alert.get("source_ip"))],
            ["Destination IP", safe_text(alert.get("destination_ip"))],
        ]

        finding_table = Table(
            finding_data,
            colWidths=[40 * mm, 125 * mm],
        )

        finding_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#FFF0F6")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))

        story.append(finding_table)
        story.append(Spacer(1, 6))

        story.append(Paragraph(
            "<b>Description:</b> "
            + safe_text(alert.get("description")),
            body_style,
        ))

        evidence = json.dumps(
            alert.get("evidence", {}),
            indent=2,
            ensure_ascii=True,
        )

        story.append(Paragraph(
            "<b>Evidence:</b>",
            body_style,
        ))

        story.append(Paragraph(
            safe_text(evidence),
            small_style,
        ))


        # MITRE ATT&CK Mapping
        mitre_info = alert.get("mitre")

        if isinstance(mitre_info, dict):

            story.append(Paragraph(
                "<b>MITRE ATT&CK Mapping:</b>",
                body_style,
            ))

            mitre_data = [
                ["Tactic", safe_text(mitre_info.get("tactic"))],
                ["Technique ID", safe_text(mitre_info.get("technique_id"))],
                ["Technique Name", safe_text(mitre_info.get("technique_name"))],
                ["Description", safe_text(mitre_info.get("description"))],
            ]

            mitre_table = Table(
                mitre_data,
                colWidths=[40 * mm, 125 * mm],
            )

            mitre_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F3E8FF")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#6B21A8")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]))

            story.append(mitre_table)
            story.append(Spacer(1, 6))

        recommendation = RECOMMENDATIONS.get(
            alert.get("alert_type"),
            "Investigate the activity, validate the evidence, "
            "and review relevant network logs."
        )

        story.append(Paragraph(
            "<b>Recommended Action:</b> "
            + safe_text(recommendation),
            body_style,
        ))

        story.append(Spacer(1, 12))

    # Disclaimer
    story.append(Paragraph("4. Assessment Notes", heading_style))

    story.append(Paragraph(
        "This report contains findings generated by NetWatch Pro "
        "using rule-based network traffic analysis. Alerts indicate "
        "potentially suspicious patterns and should be investigated "
        "before concluding that an attack occurred. Risk scores are "
        "heuristic indicators, not confirmed probabilities of compromise.",
        body_style,
    ))

    def add_page_number(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(
            18 * mm,
            10 * mm,
            "NetWatch Pro - Security Assessment Report",
        )
        canvas.drawRightString(
            A4[0] - 18 * mm,
            10 * mm,
            f"Page {document.page}",
        )
        canvas.restoreState()

    doc.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number,
    )

    pdf_bytes = buffer.getvalue()
    buffer.close()

    return pdf_bytes
