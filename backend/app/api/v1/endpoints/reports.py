"""Phase 7 PDF Security Report Center endpoints."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.models.user import User
from app.schemas.phase7 import (
    ReportGenerateRequest,
    ReportPreviewResponse,
    ReportTypesResponse,
)
from app.security.dependencies import get_current_user, require_csrf
from app.services.ai_analyst_service import AiRateLimiter
from app.services.report_service import (
    REPORT_CATALOG,
    collect_report_data,
    record_report_audit,
    render_pdf_bytes,
)

reports_router = APIRouter(prefix="/reports", tags=["PDF Security Reports"])
_report_limiter = AiRateLimiter()


def _get_settings(request: Request) -> Settings:
    return getattr(request.app.state, "settings", None) or get_settings()


@reports_router.get(
    "/types",
    response_model=ReportTypesResponse,
    summary="List authorized security report types",
)
async def list_report_types(
    current_user: User = Depends(get_current_user),
) -> ReportTypesResponse:
    available = [
        item for item in REPORT_CATALOG if (not item.admin_only or current_user.role == "admin")
    ]
    return ReportTypesResponse(reports=available)


@reports_router.post(
    "/generate",
    dependencies=[Depends(require_csrf)],
    summary="Preview summary or download a branded PDF security report",
)
async def generate_report(
    payload: ReportGenerateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    settings = _get_settings(request)

    if payload.report_type in ("admin_overview", "ml_evaluation") and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required for this report type.",
        )

    allowed, retry_after = _report_limiter.allow(
        f"report:{current_user.id}",
        max_requests=settings.report_rate_limit_max_requests,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Report generation rate limit exceeded. Please wait before retrying.",
            headers={"Retry-After": str(retry_after)},
        )

    predictor = getattr(request.app.state, "anomaly_predictor", None)
    data = collect_report_data(
        db,
        settings=settings,
        user=current_user,
        report_type=payload.report_type,
        start_date=payload.start_date,
        end_date=payload.end_date,
        predictor=predictor,
    )

    if payload.preview_only:
        return ReportPreviewResponse(
            report_type=data["report_type"],
            title=data["title"],
            start_date=data["start_date"],
            end_date=data["end_date"],
            metrics=data["metrics"],
            row_count=data["row_count"],
            truncated=data["truncated"],
        )

    pdf_bytes = render_pdf_bytes(data)
    record_report_audit(db, user_id=current_user.id, data=data)

    safe_type = re.sub(r"[^a-z0-9_]+", "-", payload.report_type.lower())
    date_tag = data["generated_at"].strftime("%Y%m%d")
    filename = f"zoro-sentinel-{safe_type}-{date_tag}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
