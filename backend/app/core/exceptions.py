"""Global exception handling returning consistent JSON error responses."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import request_id_ctx

logger = logging.getLogger("zoro_sentinel.exceptions")


def _build_error_payload(
    *,
    code: str,
    message: str,
    status_code: int,
    details: Any = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "error": {
            "code": code,
            "message": message,
            "status_code": status_code,
            "request_id": request_id_ctx.get(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    }
    if details is not None:
        payload["error"]["details"] = details
    return payload


def register_exception_handlers(app: FastAPI, *, debug: bool = False) -> None:
    """Attach global HTTP, validation, and fallback exception handlers."""

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        logger.warning(
            "HTTP exception on %s %s: %s",
            request.method,
            request.url.path,
            exc.detail,
            extra={
                "extra_fields": {
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": exc.status_code,
                }
            },
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=_build_error_payload(
                code="http_error",
                message=str(exc.detail),
                status_code=exc.status_code,
            ),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Strip raw "input" values so sensitive fields (e.g. passwords) are never echoed.
        sanitized_errors = [
            {
                "loc": err.get("loc"),
                "msg": err.get("msg"),
                "type": err.get("type"),
            }
            for err in exc.errors()
        ]
        logger.warning(
            "Request validation failed on %s %s",
            request.method,
            request.url.path,
            extra={
                "extra_fields": {
                    "method": request.method,
                    "path": request.url.path,
                    "error_count": len(sanitized_errors),
                }
            },
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=_build_error_payload(
                code="validation_error",
                message="Request validation failed.",
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                details=sanitized_errors,
            ),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception(
            "Unhandled server exception on %s %s",
            request.method,
            request.url.path,
            extra={
                "extra_fields": {
                    "method": request.method,
                    "path": request.url.path,
                }
            },
        )
        message = (
            str(exc)
            if debug
            else "An unexpected internal server error occurred."
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_build_error_payload(
                code="internal_server_error",
                message=message,
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            ),
        )
