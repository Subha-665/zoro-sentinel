"""Protected Phase 3 Login Activity & Known Devices API endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User
from app.schemas.activity import (
    ActivitySummaryResponse,
    DeviceTypeFilter,
    EventStatusFilter,
    KnownDeviceListResponse,
    LoginEventAdmin,
    LoginEventDetailAdmin,
    LoginEventPublic,
    PaginatedAdminEventsResponse,
    PaginatedUserEventsResponse,
    SortOrder,
)
from app.security.dependencies import get_current_user, require_admin
from app.services.activity_service import (
    build_activity_summary,
    get_admin_event_detail,
    list_known_devices,
    query_events,
)

user_activity_router = APIRouter(prefix="/activity", tags=["Login Activity"])
admin_activity_router = APIRouter(prefix="/admin/activity", tags=["Admin Activity"])


@user_activity_router.get(
    "/me",
    response_model=PaginatedUserEventsResponse,
    summary="List the authenticated user's login activity",
)
async def get_my_activity(
    page: int = Query(default=1, ge=1, le=1000),
    page_size: int = Query(default=20, ge=1, le=100),
    login_status: EventStatusFilter | None = Query(default=None),
    device_type: DeviceTypeFilter | None = Query(default=None),
    browser: str | None = Query(default=None, max_length=64),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    sort_order: SortOrder = Query(default="desc"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedUserEventsResponse:
    events, total, total_pages = query_events(
        db,
        user_id=current_user.id,
        admin_view=False,
        page=page,
        page_size=page_size,
        status_filter=login_status,
        device_type=device_type,
        browser=browser,
        start_date=start_date,
        end_date=end_date,
        search=search,
        sort_order=sort_order,
    )
    return PaginatedUserEventsResponse(
        events=[e for e in events if isinstance(e, LoginEventPublic)],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@user_activity_router.get(
    "/me/summary",
    response_model=ActivitySummaryResponse,
    summary="Get real login activity summary and chart series for current user",
)
async def get_my_activity_summary(
    days: int = Query(default=30, ge=1, le=365),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ActivitySummaryResponse:
    return build_activity_summary(
        db,
        user_id=current_user.id,
        days=days,
        start_date=start_date,
        end_date=end_date,
    )


@user_activity_router.get(
    "/me/devices",
    response_model=KnownDeviceListResponse,
    summary="List recognized advisory devices for current user",
)
async def get_my_known_devices(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> KnownDeviceListResponse:
    devices = list_known_devices(db, user_id=current_user.id)
    return KnownDeviceListResponse(devices=devices, total=len(devices))


@admin_activity_router.get(
    "",
    response_model=PaginatedAdminEventsResponse,
    summary="List platform-wide login activity (Admin only)",
)
async def get_admin_activity(
    page: int = Query(default=1, ge=1, le=1000),
    page_size: int = Query(default=25, ge=1, le=100),
    login_status: EventStatusFilter | None = Query(default=None),
    device_type: DeviceTypeFilter | None = Query(default=None),
    browser: str | None = Query(default=None, max_length=64),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    sort_order: SortOrder = Query(default="desc"),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PaginatedAdminEventsResponse:
    events, total, total_pages = query_events(
        db,
        user_id=None,
        admin_view=True,
        page=page,
        page_size=page_size,
        status_filter=login_status,
        device_type=device_type,
        browser=browser,
        start_date=start_date,
        end_date=end_date,
        search=search,
        sort_order=sort_order,
    )
    return PaginatedAdminEventsResponse(
        events=[e for e in events if isinstance(e, LoginEventAdmin)],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@admin_activity_router.get(
    "/summary",
    response_model=ActivitySummaryResponse,
    summary="Get platform-wide login activity summary (Admin only)",
)
async def get_admin_activity_summary(
    days: int = Query(default=30, ge=1, le=365),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ActivitySummaryResponse:
    return build_activity_summary(
        db,
        user_id=None,
        days=days,
        start_date=start_date,
        end_date=end_date,
    )


@admin_activity_router.get(
    "/{event_id}",
    response_model=LoginEventDetailAdmin,
    summary="Get detailed telemetry event and feature snapshot (Admin only)",
)
async def get_admin_activity_event(
    event_id: uuid.UUID,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> LoginEventDetailAdmin:
    detail = get_admin_event_detail(db, event_id=event_id)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Login activity event not found.",
        )
    return detail
