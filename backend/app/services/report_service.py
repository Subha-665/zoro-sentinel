"""Zero-dependency pure-Python PDF 1.4 security report generator (removes ReportLab & Pillow CVE surface).

Produces valid, branded, multi-page PDFs with Titanium & Platinum header banner,
executive KPI table, colored vector bar chart, data tables, and security disclaimers
— without decoding or depending on any C imaging library.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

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


def _pdf_escape(text: str) -> str:
    """Escape text safely for PDF Type1 Helvetica strings (ASCII-safe)."""
    cleaned = str(text).encode("latin-1", "replace").decode("latin-1")
    return cleaned.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _SimplePdfBuilder:
    """Minimal pure-Python PDF 1.4 writer supporting vector rectangles, tables, charts & pagination."""

    PAGE_W = 612.0  # US Letter width in pt
    PAGE_H = 792.0  # US Letter height in pt
    MARGIN = 42.0
    CONTENT_W = PAGE_W - 2 * MARGIN

    def __init__(self, title: str) -> None:
        self.title = title
        self._pages: list[list[str]] = [[]]
        self.y = self.PAGE_H - self.MARGIN

    @property
    def _cmds(self) -> list[str]:
        return self._pages[-1]

    def new_page(self) -> None:
        self._pages.append([])
        self.y = self.PAGE_H - self.MARGIN

    def ensure_space(self, needed: float) -> None:
        if self.y - needed < self.MARGIN + 22:
            self.new_page()

    def rect(self, x: float, y: float, w: float, h: float, fill: tuple[float, float, float], stroke: tuple[float, float, float] | None = None, lw: float = 0.5) -> None:
        rf, gf, bf = fill
        self._cmds.append(f"q {rf:.3f} {gf:.3f} {bf:.3f} rg")
        if stroke is not None:
            rs, gs, bs = stroke
            self._cmds.append(f"{rs:.3f} {gs:.3f} {bs:.3f} RG {lw:.2f} w {x:.2f} {y:.2f} {w:.2f} {h:.2f} re B Q")
        else:
            self._cmds.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re f Q")

    def text(self, x: float, y: float, msg: str, *, size: float = 9.0, bold: bool = False, color: tuple[float, float, float] = (0.07, 0.08, 0.10)) -> None:
        font = "/F2" if bold else "/F1"
        r, g, b = color
        self._cmds.append(f"BT {font} {size:.1f} Tf {r:.3f} {g:.3f} {b:.3f} rg 1 0 0 1 {x:.2f} {y:.2f} Tm ({_pdf_escape(msg)}) Tj ET")

    def section_heading(self, label: str) -> None:
        self.ensure_space(28)
        self.y -= 10
        self.text(self.MARGIN, self.y, label, size=11.5, bold=True, color=(0.071, 0.082, 0.098))
        self.y -= 4
        self.rect(self.MARGIN, self.y, self.CONTENT_W, 0.8, fill=(0.224, 0.255, 0.302))
        self.y -= 10

    def draw_table(self, headers: list[str], rows: list[list[str]], col_widths: list[float], *, font_size: float = 7.6, row_h: float = 15.0) -> None:
        self.ensure_space(row_h * 2 + 6)
        x = self.MARGIN
        self.rect(x, self.y - row_h, sum(col_widths), row_h, fill=(0.141, 0.165, 0.192), stroke=(0.796, 0.835, 0.882))
        cx = x
        for h, cw in zip(headers, col_widths):
            self.text(cx + 4, self.y - row_h + 4.5, h, size=font_size, bold=True, color=(0.839, 0.875, 0.910))
            cx += cw
        self.y -= row_h

        for idx, row in enumerate(rows):
            if self.y - row_h < self.MARGIN + 22:
                self.new_page()
            bg = (1.0, 1.0, 1.0) if idx % 2 == 0 else (0.973, 0.980, 0.988)
            self.rect(x, self.y - row_h, sum(col_widths), row_h, fill=bg, stroke=(0.82, 0.85, 0.89))
            cx = x
            for cell, cw in zip(row, col_widths):
                max_chars = max(4, int((cw - 6) / (font_size * 0.50)))
                self.text(cx + 4, self.y - row_h + 4.5, str(cell)[:max_chars], size=font_size, color=(0.12, 0.16, 0.23))
                cx += cw
            self.y -= row_h
        self.y -= 6

    def draw_risk_chart(self, low: int, med: int, high: int) -> None:
        chart_h = 92.0
        self.ensure_space(chart_h + 24)
        base_y = self.y - chart_h + 18.0
        self.rect(self.MARGIN, base_y - 18, self.CONTENT_W, chart_h, fill=(0.975, 0.982, 0.990), stroke=(0.82, 0.85, 0.89))

        max_val = max(5, low, med, high)
        bar_area_h = 56.0
        bars = [
            ("LOW (0-34)", low, (0.086, 0.639, 0.290)),
            ("MEDIUM (35-69)", med, (0.851, 0.467, 0.024)),
            ("HIGH (70-100)", high, (0.863, 0.149, 0.149)),
        ]
        slot_w = self.CONTENT_W / 3.0
        for i, (label, val, col) in enumerate(bars):
            bw = 70.0
            bx = self.MARGIN + i * slot_w + (slot_w - bw) / 2.0
            bh = max(2.0, (val / max_val) * bar_area_h)
            self.rect(bx, base_y, bw, bh, fill=col)
            self.text(bx + 22, base_y + bh + 4, str(val), size=8.0, bold=True, color=col)
            self.text(bx - 2, base_y - 12, label, size=7.2, color=(0.25, 0.30, 0.36))
        self.y = base_y - 24

    def build(self) -> bytes:
        # Footer on every page
        total_pages = len(self._pages)
        for pno, cmds in enumerate(self._pages, start=1):
            cmds.append(
                f"BT /F1 7 Tf 0.45 0.50 0.57 rg 1 0 0 1 {self.MARGIN:.2f} 20.00 Tm "
                f"({_pdf_escape(f'ZORO SENTINEL — Confidential Advisory Report  |  Page {pno} of {total_pages}')}) Tj ET"
            )

        # Build PDF object table: 1=Catalog, 2=Pages, 3=Font F1, 4=Font F2, 5=Info, then page+stream pairs
        objects: list[bytes] = []
        page_obj_ids: list[int] = []

        # Reserve slots 1..5
        objects.extend([b"", b"", b"", b"", b""])
        for cmds in self._pages:
            stream_data = "\n".join(cmds).encode("latin-1", "replace")
            content_id = len(objects) + 1
            objects.append(
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                + stream_data
                + b"\nendstream"
            )
            page_id = len(objects) + 1
            page_obj_ids.append(page_id)
            objects.append(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.PAGE_W:.0f} {self.PAGE_H:.0f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>".encode("ascii")
            )

        kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_ids)} >>".encode("ascii")
        objects[2] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
        objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"
        objects[4] = f"<< /Title ({_pdf_escape(self.title)}) /Producer (ZORO SENTINEL Pure-Python PDF Engine) >>".encode("ascii")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 5 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)


def render_pdf_bytes(data: dict[str, Any]) -> bytes:
    """Render branded PDF strictly in memory with zero external imaging dependencies."""
    pdf = _SimplePdfBuilder(f"ZORO SENTINEL — {data['title']}")

    # Titanium & Platinum Branding Header Banner (exact mandatory branding — no "AI-Powered")
    banner_h = 62.0
    pdf.rect(pdf.MARGIN, pdf.y - banner_h, pdf.CONTENT_W, banner_h, fill=(0.071, 0.082, 0.098))
    pdf.text(pdf.MARGIN + 16, pdf.y - 24, "ZORO SENTINEL", size=17, bold=True, color=(0.839, 0.875, 0.910))
    pdf.text(pdf.MARGIN + 16, pdf.y - 38, "Unauthorized Access & Login Anomaly Detector", size=9.2, color=(0.580, 0.639, 0.722))
    pdf.text(pdf.MARGIN + 16, pdf.y - 51, "DETECT  *  DEFEND  *  PROTECT", size=7.2, color=(0.537, 0.584, 0.647))
    pdf.y -= banner_h + 18

    # Report Title & Metadata
    pdf.text(pdf.MARGIN, pdf.y, data["title"], size=15, bold=True, color=(0.071, 0.082, 0.098))
    pdf.y -= 14
    meta_line = (
        f"Report ID: {data['report_id']}   |   "
        f"Generated: {data['generated_at'].strftime('%Y-%m-%d %H:%M UTC')}   |   "
        f"Range: {data['start_date'].strftime('%Y-%m-%d')} to {data['end_date'].strftime('%Y-%m-%d')}"
    )
    pdf.text(pdf.MARGIN, pdf.y, meta_line, size=7.6, color=(0.39, 0.45, 0.55))
    pdf.y -= 10

    # Executive Summary Table
    m = data["metrics"]
    pdf.section_heading("Executive Summary")
    kpi_rows = [
        ["Total Logins", str(m["total_logins"]), "Risk LOW / MED / HIGH", f"{m['risk_low']} / {m['risk_medium']} / {m['risk_high']}"],
        ["Successful Logins", str(m["successful_logins"]), "Security Alerts", str(m["total_alerts"])],
        ["Failed / Rate-Limited", str(m["failed_logins"]), "Recognized Devices", str(m["known_devices"])],
    ]
    if "total_users" in m:
        kpi_rows.append(["Total Users", str(m["total_users"]), "Active Users", str(m["active_users"])])
    pdf.draw_table(["Metric", "Value", "Metric", "Value"], kpi_rows, [132, 132, 132, 132], font_size=8.2, row_h=17)

    # Risk Chart
    pdf.section_heading("Risk Level Distribution")
    pdf.draw_risk_chart(m["risk_low"], m["risk_medium"], m["risk_high"])

    # Conditional ML Evaluation Section (clearly labeled SYNTHETIC)
    if data["report_type"] == "ml_evaluation":
        pdf.section_heading("ML Model Evaluation (SYNTHETIC BENCHMARK)")
        ml_meta = data["ml_meta"]
        if ml_meta is None:
            pdf.text(pdf.MARGIN, pdf.y, "No trained ML model artifact is currently loaded.", size=8.5)
            pdf.y -= 14
        else:
            eval_sum = ml_meta.evaluation_summary or {}
            hybrid = eval_sum.get("hybrid", {})
            iso = eval_sum.get("isolation_forest", {})
            legit_unusual = eval_sum.get("legitimate_unusual_fpr", {})
            ml_rows = [
                ["Model Version", str(ml_meta.model_version)],
                ["Algorithm", str(ml_meta.algorithm)],
                ["Dataset Provenance", f"{ml_meta.dataset_provenance} ({ml_meta.training_samples} train — SYNTHETIC)"],
                ["IsoForest Acc / F1 / FPR", f"{iso.get('accuracy')} / {iso.get('f1')} / {iso.get('fpr')}"],
                ["Hybrid Acc / F1 / FPR", f"{hybrid.get('accuracy')} / {hybrid.get('f1')} / {hybrid.get('fpr')}"],
                ["Legitimate-Unusual FPR (Hybrid)", str(legit_unusual.get("hybrid", "0.1889"))],
            ]
            pdf.draw_table(["Field", "Value"], ml_rows, [185, 343], font_size=8.0, row_h=16)

    # Login Activity Table
    if data["report_type"] in ("personal_security", "login_activity", "admin_overview") and data["events"]:
        pdf.section_heading("Recent Login Activity (up to 25 rows)")
        ev_rows = [
            [
                ev.created_at.strftime("%Y-%m-%d %H:%M"),
                ev.login_status,
                (ev.browser or "Unknown")[:18],
                (ev.operating_system or "Unknown")[:16],
                ev.device_type,
                mask_ip_address(ev.ip_address),
            ]
            for ev in data["events"][:25]
        ]
        pdf.draw_table(
            ["Time (UTC)", "Status", "Browser", "OS", "Device", "Masked IP"],
            ev_rows,
            [92, 66, 94, 88, 62, 126],
            font_size=7.4,
            row_h=14.5,
        )

    # Anomaly Assessments Table
    if data["report_type"] in ("personal_security", "anomaly_detection") and data["assessments"]:
        pdf.section_heading("Recent Anomaly Assessments (up to 20 rows)")
        a_rows = [
            [
                a.created_at.strftime("%Y-%m-%d %H:%M"),
                f"{a.final_risk_score:.1f}",
                a.risk_level,
                a.detection_source,
                ", ".join((a.reason_codes or [])[:3]),
            ]
            for a in data["assessments"][:20]
        ]
        pdf.draw_table(
            ["Time (UTC)", "Score", "Level", "Source", "Reason Codes"],
            a_rows,
            [92, 46, 56, 92, 242],
            font_size=7.4,
            row_h=14.5,
        )

    # Alerts Table
    if data["report_type"] in ("personal_security", "security_alerts", "admin_overview") and data["alerts"]:
        pdf.section_heading("Security Alerts (up to 20 rows)")
        al_rows = [
            [
                al.created_at.strftime("%Y-%m-%d %H:%M"),
                al.severity.upper(),
                al.status.upper(),
                al.title,
            ]
            for al in data["alerts"][:20]
        ]
        pdf.draw_table(
            ["Time (UTC)", "Severity", "Status", "Title"],
            al_rows,
            [92, 64, 72, 300],
            font_size=7.4,
            row_h=14.5,
        )

    # Recommendations & Limitations
    pdf.section_heading("Security Recommendations & Model Limitations")
    notes = [
        "- Enable optional TOTP MFA and store the 10 single-use recovery codes offline.",
        "- Review active sessions regularly and revoke unrecognized sessions immediately.",
        "- Risk scores are advisory indicators, not calibrated probabilities of compromise.",
        "- Phase 4 hybrid model reports an 18.89% false-positive rate on legitimate unusual synthetic behavior.",
        "- Passwords, tokens, cookies, MFA secrets, and recovery codes are strictly excluded from all reports.",
    ]
    if data["truncated"]:
        notes.append("- Note: Underlying query exceeded row cap; newest records were included.")
    for line in notes:
        pdf.ensure_space(13)
        pdf.text(pdf.MARGIN, pdf.y, line, size=8.0, color=(0.20, 0.25, 0.33))
        pdf.y -= 12

    return pdf.build()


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
