"""FastAPI application factory."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from app import __version__
from app.api import api_router
from app.api.response import mock_router
from app.config import get_settings
from app.database import init_db, session_scope
from app.detection import policy
from app.detection.engine import sync_rules
from app.services import settings as settings_service


def _error(status: int, code: str, message: str, details: list | None = None) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message, "details": details or []}},
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    init_db()
    with session_scope() as db:
        sync_rules(db)
        settings_service.apply_runtime(db, settings)
    settings.resolve_fingerprint_salt()
    settings.resolve_webhook_secret()
    settings.quarantine_root.mkdir(parents=True, exist_ok=True)
    if settings.demo_seed_on_start and not settings.is_production:
        _seed_demo(settings)
    yield
    policy.clear_overrides()


def _seed_demo(settings) -> None:
    """First start of the demo: replay the simulated datasets if nothing has been ingested yet."""
    from sqlalchemy import func, select

    from app.api.deps import build_pipeline
    from app.models import Event
    from app.services import demo

    with session_scope() as db:
        if db.scalar(select(func.count()).select_from(Event)) or not demo.available_datasets(settings.sample_data_dir):
            return
        result = demo.replay(db, build_pipeline(db, settings), settings.sample_data_dir, None,
                             max_events=settings.max_batch_events)
        logging.getLogger("agentsentinel").info("Seeded demo data: %s", {k: result.get(k) for k in
                                                                       ("accepted", "alerts_created")})


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="AgentSentinel API",
        version=__version__,
        description="Security monitoring for AI coding agents. Telemetry in v0.1 is simulated.",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["GET", "POST", "PATCH", "PUT"],
        allow_headers=["Content-Type", "X-API-Key", "X-AgentSentinel-UI"],
    )

    @app.exception_handler(HTTPException)
    async def _http_error(_: Request, exc: HTTPException) -> JSONResponse:
        codes = {
            400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found",
            409: "conflict", 413: "payload_too_large", 422: "validation_error", 503: "unavailable",
        }
        code = codes.get(exc.status_code, "error")
        if isinstance(exc.detail, dict):
            return _error(exc.status_code, code, exc.detail.get("message", ""), exc.detail.get("details"))
        return _error(exc.status_code, code, str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = [
            {"loc": list(e.get("loc", [])), "message": e.get("msg", "")} for e in exc.errors()
        ]
        return _error(422, "validation_error", "Request validation failed", details)

    app.include_router(api_router)
    app.include_router(mock_router)
    return app


app = create_app()
