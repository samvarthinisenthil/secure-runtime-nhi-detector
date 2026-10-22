"""Generates a PDF executive report from real database data."""
import io
from datetime import datetime

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

from db_models import NHIIdentity, Alert


def generate_pdf_report():
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter)
    styles = getSampleStyleSheet()
    elements = []

    nhis = NHIIdentity.query.all()
    open_alerts = Alert.query.filter_by(status="Open").count()
    critical = sum(1 for n in nhis if n.final_risk == "Critical")
    high = sum(1 for n in nhis if n.final_risk == "High")

    elements.append(Paragraph("NHI Security Report", styles["Title"]))
    elements.append(Paragraph(datetime.utcnow().strftime("Generated %Y-%m-%d %H:%M UTC"), styles["Normal"]))
    elements.append(Spacer(1, 16))

    elements.append(Paragraph("Executive Summary", styles["Heading2"]))
    elements.append(
        Paragraph(
            f"Total NHIs: {len(nhis)} | Critical: {critical} | High: {high} | Open Alerts: {open_alerts}",
            styles["Normal"],
        )
    )
    elements.append(Spacer(1, 12))

    elements.append(Paragraph("Top Risk Identities", styles["Heading2"]))
    data = [["Name", "Type", "Source", "Final Risk", "Score"]]
    for n in sorted(nhis, key=lambda x: x.final_score or 0, reverse=True)[:15]:
        data.append([n.name, n.nhi_type, n.source, n.final_risk, str(n.final_score)])

    table = Table(data, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1f2e")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]
        )
    )
    elements.append(table)

    doc.build(elements)
    buf.seek(0)
    return buf
