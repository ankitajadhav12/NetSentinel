import io
from datetime import datetime, timezone
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas


def build_security_pdf(
    generated_by: str,
    period_days: int,
    total_events: int,
    alerts: list,
    suspicious_ips: list,
) -> bytes:
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    y = height - 50

    pdf.setFont("Helvetica-Bold", 16)
    pdf.drawString(48, y, "NetSentinel Security Operations Report")
    y -= 20
    pdf.setFont("Helvetica", 9)
    pdf.drawString(
        48,
        y,
        f"Generated: {datetime.now(timezone.utc).isoformat()} | Analyst: {generated_by} | Window: {period_days}d",
    )
    y -= 24

    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(48, y, "1. Executive Summary")
    y -= 16
    pdf.setFont("Helvetica", 10)
    pdf.drawString(48, y, f"Total Network Events Analyzed: {total_events}")
    y -= 14
    pdf.drawString(48, y, f"Total Security Alerts: {len(alerts)}")
    y -= 22

    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(48, y, "2. Flagged Suspicious IPs")
    y -= 16
    pdf.setFont("Helvetica", 9)
    for ip_row in suspicious_ips[:12]:
        if y < 80:
            pdf.showPage()
            y = height - 50
        pdf.drawString(
            48,
            y,
            f"- {ip_row.ip_address} [{ip_row.ip_type}] | Risk: {ip_row.risk_score}/100 | Alerts: {ip_row.alert_count}",
        )
        y -= 13
    y -= 12

    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(48, y, "3. Alert Evidence & Recommended Actions")
    y -= 16
    pdf.setFont("Helvetica", 9)
    for alert in alerts[:30]:
        if y < 90:
            pdf.showPage()
            y = height - 50
        pdf.setFont("Helvetica-Bold", 9)
        pdf.drawString(48, y, f"[{alert.severity}] #{alert.id} {alert.title} ({alert.status})")
        y -= 12
        pdf.setFont("Helvetica", 8.5)
        pdf.drawString(48, y, f"Source: {alert.source_ip} | Rule: {alert.rule_name} | Events: {alert.event_count}")
        y -= 11
        pdf.drawString(48, y, f"Action: {alert.recommended_action[:95]}")
        y -= 16

    pdf.save()
    buffer.seek(0)
    return buffer.getvalue()
