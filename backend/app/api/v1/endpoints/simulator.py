"""Phase 7 Admin-only Isolated Security Simulation Laboratory endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.models.user import User
from app.schemas.phase7 import (
    SimulatorRunRequest,
    SimulatorRunResponse,
    SimulatorScenarioInfo,
)
from app.security.dependencies import require_admin, require_csrf
from app.services.simulator_service import list_scenarios, run_isolated_simulation

simulator_router = APIRouter(prefix="/admin/simulator", tags=["Admin Security Simulator"])


@simulator_router.get(
    "/scenarios",
    response_model=list[SimulatorScenarioInfo],
    summary="List isolated defensive simulation scenarios (Admin only)",
)
async def get_simulator_scenarios(
    _admin: User = Depends(require_admin),
) -> list[SimulatorScenarioInfo]:
    return list_scenarios()


@simulator_router.post(
    "/run",
    response_model=SimulatorRunResponse,
    dependencies=[Depends(require_csrf)],
    summary="Execute an isolated synthetic scenario through the ML pipeline (Admin only)",
)
async def run_simulator_scenario(
    payload: SimulatorRunRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SimulatorRunResponse:
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    predictor = getattr(request.app.state, "anomaly_predictor", None)
    try:
        return run_isolated_simulation(
            db,
            admin_user_id=admin.id,
            scenario_id=payload.scenario_id,
            custom_overrides=payload.custom_overrides,
            predictor=predictor,
            settings=settings,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
