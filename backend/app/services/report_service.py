"""Server-side ReportLab PDF security report generator with branding, tables & vector charts."""

from __future__ import annotations

import io
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.database.base import utc_now
from app.ml.predictor import AnomalyPredictor
from app.models.activity import KnownDevice, LoginEvent
from app.models.anomaly import AnomalyAssessment
from app.models.phase7 import ReportGenerationAudit
from app.models.realtime import SecurityAlert
from app.models.user import User
from app.schemas.phase7 import ReportType, ReportTypeInfo
from app.services.ip_service import mask_ip_address

REPORT_CATALOG: list[ReportTypeInfo] = [
    ReportTypeInfo(
        report_type="personal_security",
        title="Personal Account Security Report",
        description="Executive summary of your logins, anomaly risk scores, alerts, and recognized devices.",
        admin_only=False,
    ),
    ReportTypeInfo(
        report_type="login_activity",
        title="Login Activity Report",
        description="Detailed table of login attempts with browser, device, and masked IP details.",
        admin_only=False,
    ),
    ReportTypeInfo(
        report_type="anomaly_detection",
        title="Anomaly Detection Report",
        description="Hybrid ML + rule-based risk assessments, scores, and reason codes.",
        admin_only=False,
    ),
    ReportTypeInfo(
        report_type="security_alerts",
        title="Security Alert Report",
        description="Generated advisory alerts, severities, and resolution statuses.",
        admin_only=False,
    ),
    ReportTypeInfo(
        report_type="admin_overview",
        title="Administrator Security Overview",
        description="Platform-wide authentication counts, risk breakdown, users, and alert posture.",
        admin_only=True,
    ),
    ReportTypeInfo(
        report_type="ml_evaluation",
        title="ML Model Evaluation Report",
        description="Active Isolation Forest metadata and synthetic evaluation metrics (clearly labeled).",
        admin_only=True,
    ),
]

TITANIUM_DARK = colors.HexColor("#121519")
TITANIUM_CARD = colors.HexColor("#242A31")
PLATINUM = colors.HexColor("#D6DFE8")
STEEL = colors.HexColor("#64748B")
BORDER = colors.HexColor("#CBD5E1")
SUCCESS = colors.HexColor("#16A34A")
WARNING = colors.HexColor("#D97706")
CRITICAL = colors.HexColor("#DC2626")


def _normalize_dt(value: datetime | None, default: datetime) -> datetime:
    if value is None:
        return default
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _get_title(report_type: ReportType) -> str:
    for item in REPORT_CATALOG:
        if item.report_type == report_type:
            return item.title
    return "ZORO SENTINEL Security Report"


def collect_report_data(
    db: Session,
    *,
    settings: Settings,
    user: User,
    report_type: ReportType,
    start_date: datetime | None,
    end_date: datetime | None,
    predictor: AnomalyPredictor | None = None,
) -> dict[str, Any]:
    now = utc_now()
    norm_end = _normalize_dt(end_date, now)
    norm_start = _normalize_dt(start_date, norm_end - timedelta(days=30))
    if norm_start > norm_end:
        norm_start, norm_end = norm_end - timedelta(days=30), norm_end
    if (norm_end - norm_start).days > 365:
        norm_start = norm_end - timedelta(days=365)

    max_rows = settings.report_max_rows
    is_admin_report = report_type in ("admin_overview", "ml_evaluation")
    scoped_uid = None if (user.role == "admin" and is_admin_report) else user.id

    ev_q = db.query(LoginEvent).filter(
        LoginEvent.created_at >= norm_start,
        LoginEvent.created_at <= norm_end,
    )
    assess_q = db.query(AnomalyAssessment).filter(
        AnomalyAssessment.created_at >= norm_start,
        AnomalyAssessment.created_at <= norm_end,
    )
    alert_q = db.query(SecurityAlert).filter(
        SecurityAlert.created_at >= norm_start,
        SecurityAlert.created_at <= norm_end,
    )
    dev_q = db.query(KnownDevice)

    if scoped_uid is not None:
        ev_q = ev_q.filter(LoginEvent.user_id == scoped_uid)
        assess_q = assess_q.filter(AnomalyAssessment.user_id == scoped_uid)
        alert_q = alert_q.filter(SecurityAlert.user_id == scoped_uid)
        dev_q = dev_q.filter(KnownDevice.user_id == scoped_uid)

    events = ev_q.order_by(LoginEvent.created_at.desc()).limit(max_rows + 1).all()
    truncated = len(events) > max_rows
    events = events[:max_rows]
    assessments = assess_q.order_by(AnomalyAssessment.created_at.desc()).limit(max_rows).all()
    alerts = alert_q.order_by(SecurityAlert.created_at.desc()).limit(max_rows).all()
    devices = dev_q.order_by(KnownDevice.last_seen_at.desc()).limit(100).all()

    login_events = [e for e in events if e.event_type == "login"]
    successful = sum(1 for e in login_events if e.login_status == "success")
    failed = sum(1 for e in login_events if e.login_status in ("failed", "rate_limited"))

    risk_counts = {
        "LOW": sum(1 for a in assessments if a.risk_level == "LOW"),
        "MEDIUM": sum(1 for a in assessments if a.risk_level == "MEDIUM"),
        "HIGH": sum(1 for a in assessments if a.risk_level == "HIGH"),
    }

    ml_meta = predictor.metadata if (predictor and predictor.is_available) else None

    metrics: dict[str, Any] = {
        "total_logins": len(login_events),
        "successful_logins": successful,
        "failed_logins": failed,
        "risk_low": risk_counts["LOW"],
        "risk_medium": risk_counts["MEDIUM"],
        "risk_high": risk_counts["HIGH"],
        "total_alerts": len(alerts),
        "known_devices": len(devices),
    }
    if is_admin_report and report_type == "admin_overview":
        metrics["total_users"] = int(db.query(User).count())
        metrics["active_users"] = int(db.query(User).filter(User.is_active.is_(True)).count())
    if ml_meta is not None:
        metrics["model_version"] = ml_meta.model_version
        metrics["training_samples"] = ml_meta.training_samples

    return {
        "report_id": str(uuid.uuid4()),
        "report_type": report_type,
        "title": _get_title(report_type),
        "generated_at": now,
        "start_date": norm_start,
        "end_date": norm_end,
        "metrics": metrics,
        "events": events,
        "assessments": assessments,
        "alerts": alerts,
        "devices": devices,
        "ml_meta": ml_meta,
        "truncated": truncated,
        "row_count": max(len(events), len(assessments), len(alerts)),
    }


def _risk_bar_chart(low: int, med: int, high: int) -> Drawing:
    drawing = Drawing(420, 145)
    chart = VerticalBarChart()
    chart.x = 45
    chart.y = 25
    chart.height = 100
    chart.width = 330
    chart.data = [[low, med, high]]
    chart.categoryAxis.categoryNames = ["LOW (0-34)", "MEDIUM (35-69)", "HIGH (70-100)"]
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(5, low, med, high) + 2
    chart.bars[0].fillColor = TITANIUM_CARD
    chart.bars[(0, 0)].fillColor = SUCCESS
    chart.bars[(0, 1)].fillColor = WARNING
    chart.bars[(0, 2)].fillColor = CRITICAL
    drawing.add(chart)
    return drawing


def render_pdf_bytes(data: dict[str, Any]) -> bytes:
    """Render professional branded PDF strictly in memory (never written to public dirs)."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"ZORO SENTINEL — {data['title']}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ZoroTitle", parent=styles["Heading1"], fontSize=18, textColor=TITANIUM_DARK, spaceAfter=2
    )
    sub_style = ParagraphStyle(
        "ZoroSub", parent=styles["Normal"], fontSize=9.5, textColor=STEEL, spaceAfter=8
    )
    h2_style = ParagraphStyle(
        "ZoroH2", parent=styles["Heading2"], fontSize=12, textColor=TITANIUM_DARK, spaceBefore=10, spaceAfter=4
    )
    body_style = ParagraphStyle(
        "ZoroBody", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#1E293B"), leading=13
    )

    story: list[Any] = []
    # Header Branding Banner (Exact mandatory branding — no "AI-Powered")
    header_tbl = Table(
        [
            [Paragraph("<font color='#D6DFE8' size='16'><b>ZORO SENTINEL</b></font><br/>"
                       "<font color='#94A3B8' size='9'>Unauthorized Access &amp; Login Anomaly Detector</font><br/>"
                       "<font color='#8995A5' size='7'>DETECT &bull; DEFEND &bull; PROTECT</font>", body_style)]
        ],
        colWidths=[7.3 * inch],
    )
    header_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), TITANIUM_DARK),
                ("LEFTPADDING", (0, 0), (-1, -1), 16),
                ("RIGHTPADDING", (0, 0), (-1, -1), 16),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
            ]
        )
    )
    story.append(header_tbl)
    story.append(Spacer(1, 10))

    story.append(Paragraph(data["title"], title_style))
    story.append(
        Paragraph(
            f"Report ID: {data['report_id']} &nbsp;|&nbsp; "
            f"Generated: {data['generated_at'].strftime('%Y-%m-%d %H:%M UTC')} &nbsp;|&nbsp; "
            f"Range: {data['start_date'].strftime('%Y-%m-%d')} to {data['end_date'].strftime('%Y-%m-%d')}",
            sub_style,
        )
    )

    # Executive Summary KPI Table
    m = data["metrics"]
    story.append(Paragraph("Executive Summary", h2_style))
    kpi_rows = [
        ["Metric", "Value", "Metric", "Value"],
        ["Total Logins", str(m["total_logins"]), "Risk LOW / MED / HIGH", f"{m['risk_low']} / {m['risk_medium']} / {m['risk_high']}"],
        ["Successful Logins", str(m["successful_logins"]), "Security Alerts", str(m["total_alerts"])],
        ["Failed / Rate-Limited", str(m["failed_logins"]), "Recognized Devices", str(m["known_devices"])],
    ]
    if "total_users" in m:
        kpi_rows.append(["Total Users", str(m["total_users"]), "Active Users", str(m["active_users"])])

    kpi_tbl = Table(kpi_rows, colWidths=[1.8 * inch, 1.85 * inch, 1.8 * inch, 1.85 * inch])
    kpi_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), TITANIUM_CARD),
                ("TEXTCOLOR", (0, 0), (-1, 0), PLATINUM),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(kpi_tbl)
    story.append(Spacer(1, 10))

    # Vector Risk Distribution Chart
    story.append(Paragraph("Risk Level Distribution", h2_style))
    story.append(_risk_bar_chart(m["risk_low"], m["risk_medium"], m["risk_high"]))
    story.append(Spacer(1, 8))

    # Conditional Section: ML Evaluation (clearly labeled SYNTHETIC)
    if data["report_type"] == "ml_evaluation":
        story.append(Paragraph("ML Model Evaluation (SYNTHETIC BENCHMARK)", h2_style))
        ml_meta = data["ml_meta"]
        if ml_meta is None:
            story.append(Paragraph("No trained ML model artifact is currently loaded.", body_style))
        else:
            eval_sum = ml_meta.evaluation_summary or {}
            hybrid = eval_sum.get("hybrid", {})
            iso = eval_sum.get("isolation_forest", {})
            legit_unusual = eval_sum.get("legitimate_unusual_fpr", {})
            ml_tbl = Table(
                [
                    ["Field", "Value"],
                    ["Model Version", str(ml_meta.model_version)],
                    ["Algorithm", str(ml_meta.algorithm)],
                    ["Dataset Provenance", f"{ml_meta.dataset_provenance} ({ml_meta.training_samples} train samples — SYNTHETIC)"],
                    ["IsoForest Accuracy / F1 / FPR", f"{iso.get('accuracy')} / {iso.get('f1')} / {iso.get('fpr')}"],
                    ["Hybrid Accuracy / F1 / FPR", f"{hybrid.get('accuracy')} / {hybrid.get('f1')} / {hybrid.get('fpr')}"],
                    ["Legitimate-Unusual FPR (Hybrid)", str(legit_unusual.get("hybrid", "0.1889"))],
                ],
                colWidths=[2.6 * inch, 4.7 * inch],
            )
            ml_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), TITANIUM_CARD),
                        ("TEXTCOLOR", (0, 0), (-1, 0), PLATINUM),
                        ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
                        ("PADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            story.append(ml_tbl)
            story.append(
                Paragraph(
                    "<i>Disclaimer: Metrics above are measured strictly on synthetic held-out data, "
                    "not production ground-truth attacks.</i>",
                    body_style,
                )
            )
        story.append(Spacer(1, 8))

    # Login Activity Table (bounded preview)
    if data["report_type"] in ("personal_security", "login_activity", "admin_overview") and data["events"]:
        story.append(Paragraph(f"Recent Login Activity (up to 25 rows shown)", h2_style))
        ev_rows = [["Time (UTC)", "Status", "Browser", "OS", "Device", "Masked IP"]]
        for ev in data["events"][:25]:
            ev_rows.append(
                [
                    ev.created_at.strftime("%Y-%m-%d %H:%M"),
                    ev.login_status,
                    (ev.browser or "Unknown")[:18],
                    (ev.operating_system or "Unknown")[:16],
                    ev.device_type,
                    mask_ip_address(ev.ip_address),
                ]
            )
        ev_tbl = Table(ev_rows, colWidths=[1.35 * inch, 0.85 * inch, 1.3 * inch, 1.2 * inch, 0.9 * inch, 1.7 * inch])
        ev_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), TITANIUM_CARD),
                    ("TEXTCOLOR", (0, 0), (-1, 0), PLATINUM),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ev_tbl)
        story.append(Spacer(1, 8))

    # Anomaly Assessments Table
    if data["report_type"] in ("personal_security", "anomaly_detection") and data["assessments"]:
        story.append(Paragraph("Recent Anomaly Assessments (up to 20 rows shown)", h2_style))
        a_rows = [["Time (UTC)", "Score", "Level", "Source", "Reason Codes"]]
        for a in data["assessments"][:20]:
            a_rows.append(
                [
                    a.created_at.strftime("%Y-%m-%d %H:%M"),
                    f"{a.final_risk_score:.1f}",
                    a.risk_level,
                    a.detection_source,
                    ", ".join((a.reason_codes or [])[:3])[:44],
                ]
            )
        a_tbl = Table(a_rows, colWidths=[1.3 * inch, 0.65 * inch, 0.8 * inch, 1.25 * inch, 3.3 * inch])
        a_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), TITANIUM_CARD),
                    ("TEXTCOLOR", (0, 0), (-1, 0), PLATINUM),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(a_tbl)
        story.append(Spacer(1, 8))

    # Alerts Table
    if data["report_type"] in ("personal_security", "security_alerts", "admin_overview") and data["alerts"]:
        story.append(Paragraph("Security Alerts (up to 20 rows shown)", h2_style))
        al_rows = [["Time (UTC)", "Severity", "Status", "Title"]]
        for al in data["alerts"][:20]:
            al_rows.append(
                [
                    al.created_at.strftime("%Y-%m-%d %H:%M"),
                    al.severity.upper(),
                    al.status.upper(),
                    al.title[:58],
                ]
            )
        al_tbl = Table(al_rows, colWidths=[1.3 * inch, 0.85 * inch, 1.0 * inch, 4.15 * inch])
        al_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), TITANIUM_CARD),
                    ("TEXTCOLOR", (0, 0), (-1, 0), PLATINUM),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(al_tbl)

    # Recommendations & Limitations
    story.append(Paragraph("Security Recommendations & Model Limitations", h2_style))
    story.append(
        Paragraph(
            "&bull; Enable optional TOTP MFA and store recovery codes offline.<br/>"
            "&bull; Review active sessions regularly and revoke unrecognized sessions.<br/>"
            "&bull; Anomaly risk scores are advisory indicators, not calibrated probabilities of compromise. "
            "The Phase 4 hybrid model reports an 18.89% false-positive rate on legitimate unusual synthetic behavior.<br/>"
            "&bull; Passwords, authentication tokens, cookies, MFA secrets, and recovery codes are strictly excluded from all reports.",
            body_style,
        )
    )
    if data["truncated"]:
        story.append(
            Paragraph("<i>Note: Underlying query exceeded row cap; newest records were included.</i>", body_style)
        )

    doc.build(story)
    return buf.getvalue()


def record_report_audit(
    db: Session,
    *,
    user_id: uuid.UUID,
    data: dict[str, Any],
) -> None:
    row = ReportGenerationAudit(
        id=uuid.UUID(data["report_id"]),
        user_id=user_id,
        report_type=data["report_type"],
        start_date=data["start_date"],
        end_date=data["end_date"],
        row_count=int(data["row_count"]),
        status="generated",
        created_at=utc_now(),
    )
    db.add(row)
    db.commit()
