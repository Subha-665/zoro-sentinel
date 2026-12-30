"""Aggregated API v1 router (Phases 1–7)."""

from fastapi import APIRouter

from app.api.v1.endpoints.activity import (
    admin_activity_router,
    user_activity_router,
)
from app.api.v1.endpoints.admin import router as admin_router
from app.api.v1.endpoints.ai import ai_router
from app.api.v1.endpoints.analytics import analytics_router
from app.api.v1.endpoints.anomalies import (
    admin_anomalies_router,
    admin_ml_router,
    user_anomalies_router,
)
from app.api.v1.endpoints.auth import router as auth_router
from app.api.v1.endpoints.geo import admin_geo_router, user_geo_router
from app.api.v1.endpoints.mfa import mfa_router
from app.api.v1.endpoints.realtime import (
    admin_alerts_router,
    admin_audit_router,
    notifications_router,
    user_alerts_router,
    ws_router,
)
from app.api.v1.endpoints.reports import reports_router
from app.api.v1.endpoints.simulator import simulator_router
from app.api.v1.endpoints.status import router as status_router

api_v1_router = APIRouter()
api_v1_router.include_router(status_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(mfa_router)
api_v1_router.include_router(admin_router)
api_v1_router.include_router(user_activity_router)
api_v1_router.include_router(admin_activity_router)
api_v1_router.include_router(user_anomalies_router)
api_v1_router.include_router(admin_anomalies_router)
api_v1_router.include_router(admin_ml_router)
api_v1_router.include_router(ws_router)
api_v1_router.include_router(notifications_router)
api_v1_router.include_router(user_alerts_router)
api_v1_router.include_router(admin_alerts_router)
api_v1_router.include_router(admin_audit_router)
api_v1_router.include_router(ai_router)
api_v1_router.include_router(user_geo_router)
api_v1_router.include_router(admin_geo_router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(simulator_router)
api_v1_router.include_router(analytics_router)
