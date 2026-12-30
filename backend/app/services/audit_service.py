"""Append-oriented audit logging for sensitive administrative and security actions."""

from __future__ import annotations

import logging
import uuid
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from app.core.logging import request_id_ctx
from app.database.base import utc_now
from app.models.realtime import SecurityAuditLog

logger = logging.getLogger("zoro_sentinel.audit")

_BLOCKED_KEYS = ("password", "secret", "token", "cookie", "recovery", "qr")


def _sanitize_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    safe: dict[str, Any] = {}
    for key, value in metadata.items():
        if any(blocked in key.lower() for blocked in _BLOCKED_KEYS):
            continue
        safe[key] = value
    return safe


def record_audit_log(
    db_or_factory: Session | sessionmaker[Session],
    *,
    actor_user_id: uuid.UUID | None,
    action_type: str,
    target_resource: str,
    outcome: str = "success",
    metadata: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> SecurityAuditLog | None:
    """Persist a sanitized audit record safely without exposing secrets."""
    owns_session = isinstance(db_or_factory, sessionmaker)
    db = db_or_factory() if owns_session else db_or_factory
    try:
        row = SecurityAuditLog(
            id=uuid.uuid4(),
            actor_user_id=actor_user_id,
            action_type=action_type[:64],
            target_resource=target_resource[:128],
            metadata_json=_sanitize_metadata(metadata),
            request_id=(request_id or request_id_ctx.get() or None),
            outcome=outcome[:24],
            created_at=utc_now(),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row
    except Exception as exc:
        db.rollback()
        logger.error("Failed writing security audit log: %s", exc.__class__.__name__)
        return None
    finally:
        if owns_session:
            db.close()
