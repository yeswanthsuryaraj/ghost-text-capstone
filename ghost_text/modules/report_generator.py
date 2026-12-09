"""
Ghost Text - Security Report Generation Engine
Generates executive PDF forensic incident reports and exports audit detection history to CSV.
Leverages ReportLab to produce publication-grade, cybersecurity-styled documentation.
"""

import csv
import io
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle
)


def export_detection_history_csv(events: List[Dict[str, Any]]) -> str:
    """
    Export security analysis and detection history to CSV format.
    """
    output = io.StringIO()
    fields = [
        "id", "timestamp", "source_name", "carrier_type", "risk_score",
        "severity", "destination_ip", "file_hash", "file_size_bytes", "findings_summary"
    ]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction='ignore')
    writer.writeheader()
    for ev in events:
        row = {
            "id": ev.get("id", ""),
            "timestamp": ev.get("timestamp", ""),
            "source_name": ev.get("source_name", ev.get("filename", "unknown_file")),
            "carrier_type": ev.get("carrier_type", "UNKNOWN"),
            "risk_score": ev.get("risk_score", 0.0),
            "severity": ev.get("severity", "LOW"),
            "destination_ip": ev.get("destination_ip", "INTERNAL"),
            "file_hash": ev.get("file_hash", ev.get("file_hash_sha256", "")),
            "file_size_bytes": ev.get("file_size_bytes", ev.get("file_size", 0)),
            "findings_summary": ev.get("findings_summary", "")
        }
        writer.writerow(row)
    return output.getvalue()


def generate_security_report_pdf(
    incident_data: Dict[str, Any],
    analyst_name: str = "Ghost Text Security Analyst",
    output_path: Optional[str] = None
) -> bytes:
    """
    Generate a formal PDF security forensic incident report using ReportLab.
    
    Args:
        incident_data: Dict with filename, file_hash_sha256, risk_score, severity,
                       destination_ip, alerts, findings_breakdown, etc.
        analyst_name: Name of investigating analyst.
        output_path: Optional file path to write to disk.
        
    Returns:
        Raw PDF bytes.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom Cyber Styles
    primary_color = colors.HexColor("#0f172a")     # Dark Slate
    accent_blue = colors.HexColor("#0284c7")       # Cyber Blue
    accent_purple = colors.HexColor("#7c3aed")     # Tech Purple
    text_color = colors.HexColor("#1e293b")        # Deep Charcoal
    light_bg = colors.HexColor("#f8fafc")

    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=accent_blue
    )
    subtitle_style = ParagraphStyle(
        'DocSubTitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#64748b")
    )
    section_heading = ParagraphStyle(
        'SectionHeading',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=17,
        textColor=primary_color,
        spaceAfter=6
    )
    body_style = ParagraphStyle(
        'Body',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=text_color
    )
    code_style = ParagraphStyle(
        'Code',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#0f172a")
    )

    severity = incident_data.get("severity", "LOW")
    sev_colors = {
        "CRITICAL": colors.HexColor("#dc2626"),
        "HIGH": colors.HexColor("#ea580c"),
        "MEDIUM": colors.HexColor("#eab308"),
        "LOW": colors.HexColor("#16a34a")
    }
    sev_color = sev_colors.get(severity, colors.HexColor("#2563eb"))

    story = []

    # 1. Header Banner
    story.append(Paragraph("GHOST TEXT // SECURITY FORENSIC REPORT", title_style))
    story.append(Paragraph(
        "Dual-Carrier Steganography & Exfiltration Risk Assessment | Project Capstone",
        subtitle_style
    ))
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=2, color=accent_blue, spaceAfter=14))

    # 2. Executive Summary & Risk Gauge Box
    risk_score = incident_data.get("risk_score", 0.0)
    summary_data = [
        [
            Paragraph("<b>TARGET ARTIFACT:</b>", body_style),
            Paragraph(incident_data.get("filename", "Unknown File"), body_style),
            Paragraph("<b>ASSESSMENT RISK:</b>", body_style),
            Paragraph(f"<font color='{sev_color.hexval()}'><b>{severity} ({risk_score}/100)</b></font>", body_style)
        ],
        [
            Paragraph("<b>INVESTIGATOR:</b>", body_style),
            Paragraph(analyst_name, body_style),
            Paragraph("<b>EVALUATION TIME:</b>", body_style),
            Paragraph(incident_data.get("analysis_timestamp", datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')), body_style)
        ],
        [
            Paragraph("<b>DESTINATION:</b>", body_style),
            Paragraph(incident_data.get("destination_ip", "INTERNAL_ANALYSIS"), body_style),
            Paragraph("<b>FILE SIZE:</b>", body_style),
            Paragraph(incident_data.get("file_size_formatted", "N/A"), body_style)
        ]
    ]

    t_summary = Table(summary_data, colWidths=[1.4 * inch, 2.3 * inch, 1.4 * inch, 2.3 * inch])
    t_summary.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), light_bg),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
    ]))
    story.append(t_summary)
    story.append(Spacer(1, 15))

    # 3. Cryptographic & File Hash Verification
    story.append(Paragraph("1. Cryptographic Forensics & Target Identity", section_heading))
    file_hash = incident_data.get("file_hash_sha256", "N/A")
    hash_data = [
        [Paragraph("<b>Algorithm</b>", body_style), Paragraph("<b>Digital Signature / Hash</b>", body_style)],
        [Paragraph("SHA-256", body_style), Paragraph(f"<font name='Courier' size=8>{file_hash}</font>", body_style)]
    ]
    t_hash = Table(hash_data, colWidths=[1.5 * inch, 5.9 * inch])
    t_hash.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    story.append(t_hash)
    story.append(Spacer(1, 15))

    # 4. Detected Security Alerts
    story.append(Paragraph("2. Detection Rules & Alert Findings", section_heading))
    alerts = incident_data.get("alerts", [])
    if alerts:
        alerts_rows = [[
            Paragraph("<b>Rule</b>", body_style),
            Paragraph("<b>Severity</b>", body_style),
            Paragraph("<b>Description & Mitigations</b>", body_style)
        ]]
        for a in alerts:
            rule_name = a.get("rule", "ALERT")
            a_sev = a.get("severity", "MEDIUM")
            desc = a.get("description", "")
            mitig = a.get("mitigation", "")
            alerts_rows.append([
                Paragraph(f"<b>{rule_name}</b>", body_style),
                Paragraph(f"<font color='{sev_colors.get(a_sev, colors.black).hexval()}'><b>{a_sev}</b></font>", body_style),
                Paragraph(f"{desc}<br/><font color='#475569'><b>Mitigation:</b> {mitig}</font>", body_style)
            ])
        t_alerts = Table(alerts_rows, colWidths=[1.8 * inch, 0.9 * inch, 4.7 * inch])
        t_alerts.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        story.append(t_alerts)
    else:
        story.append(Paragraph("No active security alert thresholds exceeded.", body_style))

    story.append(Spacer(1, 15))

    # 5. Technical Steganalysis Breakdown
    story.append(Paragraph("3. Heuristic Steganalysis Analysis", section_heading))
    breakdown = incident_data.get("findings_breakdown", {})
    stego_details = breakdown.get("steganalysis", {})

    if stego_details:
        carrier = stego_details.get("carrier_type", "CARRIER")
        if carrier == "IMAGE":
            tech_rows = [
                [Paragraph("<b>Metric</b>", body_style), Paragraph("<b>Value</b>", body_style), Paragraph("<b>Baseline Evaluation</b>", body_style)],
                [Paragraph("Resolution", body_style), Paragraph(str(stego_details.get("resolution")), body_style), Paragraph("Native pixel dimensions", body_style)],
                [Paragraph("LSB Shannon Entropy", body_style), Paragraph(f"{stego_details.get('lsb_entropy')}", body_style), Paragraph("Expected: 0.65-0.94; Stego: >0.985", body_style)],
                [Paragraph("Reduced Chi-Square", body_style), Paragraph(f"{stego_details.get('reduced_chi_square')}", body_style), Paragraph("Pairs of Values equalization indicator", body_style)],
                [Paragraph("Ghost Signature", body_style), Paragraph("CONFIRMED" if stego_details.get("has_ghost_header") else "NOT DETECTED", body_style), Paragraph("LSB bit 0 magic framing verification", body_style)],
            ]
        else:
            tech_rows = [
                [Paragraph("<b>Metric</b>", body_style), Paragraph("<b>Value</b>", body_style), Paragraph("<b>Baseline Evaluation</b>", body_style)],
                [Paragraph("Total Characters", body_style), Paragraph(str(stego_details.get("total_chars")), body_style), Paragraph("Document character count", body_style)],
                [Paragraph("Zero-Width Count", body_style), Paragraph(str(stego_details.get("zero_width_count")), body_style), Paragraph("Expected: 0 in clean standard documents", body_style)],
                [Paragraph("Zero-Width Density", body_style), Paragraph(f"{stego_details.get('zero_width_ratio', 0) * 100:.2f}%", body_style), Paragraph("Ratio of invisible to total characters", body_style)],
                [Paragraph("Framing Markers", body_style), Paragraph("CONFIRMED" if stego_details.get("has_framing_markers") else "NOT DETECTED", body_style), Paragraph("Ghost Text delimiter presence", body_style)],
            ]
        t_tech = Table(tech_rows, colWidths=[2.2 * inch, 2.0 * inch, 3.2 * inch])
        t_tech.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(t_tech)
    else:
        story.append(Paragraph("Steganalysis data not attached.", body_style))

    story.append(Spacer(1, 15))

    # 6. Conclusion & Legal / Academic Disclaimer
    story.append(Paragraph("4. Contextual Analysis & Limitations", section_heading))
    disclaimer_text = (
        "<b>Important Operational Distinction:</b> Heuristic steganalysis analyzes statistical irregularities "
        "(such as LSB bit-plane entropy and Pairs-of-Values Chi-Square tests) to detect potential concealed data. "
        "These measurements indicate statistical likelihood rather than absolute mathematical certainty. "
        "True exfiltration assessment must integrate multi-layer telemetry including destination IP reputation, "
        "beaconing frequency, and egress transfer volumes."
    )
    story.append(Paragraph(disclaimer_text, body_style))
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=10))
    story.append(Paragraph(
        f"Generated automatically by Ghost Text Framework v1.0 | {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')} | Academic Capstone Demonstration",
        subtitle_style
    ))

    doc.build(story)
    pdf_bytes = buffer.getvalue()
    buffer.close()

    if output_path:
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "wb") as f:
            f.write(pdf_bytes)

    return pdf_bytes
