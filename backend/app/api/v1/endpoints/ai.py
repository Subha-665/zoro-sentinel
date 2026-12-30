"""Phase 7 protected AI Threat Analyst & ZORO AI Analyst chat endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.models.anomaly import AnomalyAssessment
from app.models.phase7 import AiConversationMessage
from app.models.realtime import SecurityAlert
from app.models.user import User
from app.schemas.auth import MessageResponse
from app.schemas.phase7 import (
    AiChatMessagePublic,
    AiChatRequest,
    AiChatResponse,
    AiExplainRequest,
    AiExplainResponse,
    AiHistoryResponse,
    AiStatusResponse,
    EvidenceReference,
)
from app.security.dependencies import get_current_user, require_csrf
from app.services.ai_analyst_service import (
    COST_NOTICE,
    PRIVACY_DISCLOSURE,
    ai_rate_limiter,
    build_sanitized_alert_payload,
    build_sanitized_assessment_payload,
    generate_structured_explanation,
    handle_ai_chat,
    persist_ai_analysis,
)

ai_router = APIRouter(prefix="/ai", tags=["AI Threat Analyst"])


def _get_settings(request: Request) -> Settings:
    return getattr(request.app.state, "settings", None) or get_settings()


def _enforce_ai_rate_limit(user_id: uuid.UUID, settings: Settings) -> None:
    allowed, retry_after = ai_rate_limiter.allow(
        f"ai:{user_id}",
        max_requests=settings.ai_rate_limit_max_requests,
        window_seconds=settings.ai_rate_limit_window_seconds,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="AI analyst rate limit exceeded. Please wait before submitting another request.",
            headers={"Retry-After": str(retry_after)},
        )


@ai_router.get("/status", response_model=AiStatusResponse, summary="Inspect AI analyst availability")
async def get_ai_status(
    request: Request,
    _user: User = Depends(get_current_user),
) -> AiStatusResponse:
    settings = _get_settings(request)
    configured = bool(settings.gemini_api_key.strip())
    active = settings.ai_analyst_enabled and configured
    return AiStatusResponse(
        enabled=settings.ai_analyst_enabled,
        external_ai_configured=configured,
        active_mode="gemini" if active else "local_fallback",
        model_name=settings.gemini_model.strip() if active else "zoro-deterministic-explainer-v1",
        timeout_seconds=settings.ai_request_timeout,
        privacy_disclosure=PRIVACY_DISCLOSURE,
        cost_notice=COST_NOTICE,
    )


@ai_router.post(
    "/explain/assessment/{assessment_id}",
    response_model=AiExplainResponse,
    dependencies=[Depends(require_csrf)],
    summary="Generate structured explanation for an authorized anomaly assessment",
)
async def explain_assessment(
    assessment_id: uuid.UUID,
    payload: AiExplainRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AiExplainResponse:
    settings = _get_settings(request)
    _enforce_ai_rate_limit(current_user.id, settings)

    query = db.query(AnomalyAssessment).filter(AnomalyAssessment.id == assessment_id)
    if current_user.role != "admin":
        query = query.filter(AnomalyAssessment.user_id == current_user.id)
    row = query.first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    sanitized, sent_fields = build_sanitized_assessment_payload(row)
    explanation, provider, model_name, external_sent = generate_structured_explanation(
        settings=settings,
        sanitized=sanitized,
        use_external_ai=payload.use_external_ai,
        consent_acknowledged=payload.consent_acknowledged,
    )
    meta = persist_ai_analysis(
        db,
        user_id=current_user.id,
        target_type="assessment",
        target_id=row.id,
        provider=provider,
        model_name=model_name,
        explanation=explanation,
    )
    return AiExplainResponse(
        analysis_id=meta.id,
        target_type="assessment",
        target_id=row.id,
        provider=provider,  # type: ignore[arg-type]
        model_name=model_name,
        external_data_sent=external_sent,
        sanitized_fields_sent=sent_fields if external_sent else [],
        explanation=explanation,
        created_at=meta.created_at,
    )


@ai_router.post(
    "/explain/alert/{alert_id}",
    response_model=AiExplainResponse,
    dependencies=[Depends(require_csrf)],
    summary="Generate structured explanation for an authorized security alert",
)
async def explain_alert(
    alert_id: uuid.UUID,
    payload: AiExplainRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AiExplainResponse:
    settings = _get_settings(request)
    _enforce_ai_rate_limit(current_user.id, settings)

    query = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id)
    if current_user.role != "admin":
        query = query.filter(SecurityAlert.user_id == current_user.id)
    row = query.first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")

    sanitized, sent_fields = build_sanitized_alert_payload(row)
    explanation, provider, model_name, external_sent = generate_structured_explanation(
        settings=settings,
        sanitized=sanitized,
        use_external_ai=payload.use_external_ai,
        consent_acknowledged=payload.consent_acknowledged,
    )
    meta = persist_ai_analysis(
        db,
        user_id=current_user.id,
        target_type="alert",
        target_id=row.id,
        provider=provider,
        model_name=model_name,
        explanation=explanation,
    )
    return AiExplainResponse(
        analysis_id=meta.id,
        target_type="alert",
        target_id=row.id,
        provider=provider,  # type: ignore[arg-type]
        model_name=model_name,
        external_data_sent=external_sent,
        sanitized_fields_sent=sent_fields if external_sent else [],
        explanation=explanation,
        created_at=meta.created_at,
    )


def _to_public_msg(row: AiConversationMessage) -> AiChatMessagePublic:
    return AiChatMessagePublic(
        id=row.id,
        role=row.role,  # type: ignore[arg-type]
        content=row.content,
        provider=row.provider,
        evidence_refs=[EvidenceReference.model_validate(r) for r in (row.evidence_refs or [])],
        created_at=row.created_at,
    )


@ai_router.post(
    "/chat",
    response_model=AiChatResponse,
    dependencies=[Depends(require_csrf)],
    summary="Chat with ZORO AI Analyst using verified DB facts",
)
async def chat_with_analyst(
    payload: AiChatRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AiChatResponse:
    settings = _get_settings(request)
    _enforce_ai_rate_limit(current_user.id, settings)

    user_msg, assistant_msg, facts, external_sent = handle_ai_chat(
        db,
        settings=settings,
        user=current_user,
        raw_message=payload.message,
        use_external_ai=payload.use_external_ai,
        consent_acknowledged=payload.consent_acknowledged,
    )
    return AiChatResponse(
        user_message=_to_public_msg(user_msg),
        assistant_message=_to_public_msg(assistant_msg),
        verified_facts=facts,
        external_data_sent=external_sent,
    )


@ai_router.get("/history", response_model=AiHistoryResponse, summary="Get user's chat history")
async def get_ai_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AiHistoryResponse:
    rows = (
        db.query(AiConversationMessage)
        .filter(AiConversationMessage.user_id == current_user.id)
        .order_by(AiConversationMessage.created_at.asc())
        .limit(60)
        .all()
    )
    return AiHistoryResponse(
        messages=[_to_public_msg(r) for r in rows],
        total=len(rows),
    )


@ai_router.delete(
    "/history",
    response_model=MessageResponse,
    dependencies=[Depends(require_csrf)],
    summary="Clear user's ZORO AI Analyst conversation history",
)
async def clear_ai_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    db.query(AiConversationMessage).filter(
        AiConversationMessage.user_id == current_user.id
    ).delete(synchronize_session=False)
    db.commit()
    return MessageResponse(message="Conversation history cleared.")
