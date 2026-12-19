"""Settings (docs/api.md GET/PUT /settings). Every change is validated and audited."""

from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_api_key
from app.config import Settings, get_settings
from app.database import get_db
from app.response.webhook import is_mock_url
from app.schemas.alert import ACTOR
from app.services import settings as settings_service

router = APIRouter(prefix="/settings", tags=["settings"])


class SettingsPut(BaseModel):
    value: dict[str, Any]
    actor: str | None = Field(default=None, pattern=ACTOR)


def _host_only(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname}/…" if parts.scheme and parts.hostname else "(configured)"


def _payload(db: Session, settings: Settings) -> dict:
    return {
        "sections": settings_service.get_all(db, settings),
        "defaults": settings_service.defaults(settings),
        # Read-only: set through environment variables, never through the API. The secret is not exposed.
        "environment": {
            # A real webhook URL is often a credential (Slack/Teams embed the token in the path): show the host only.
            "webhook_url": settings.webhook_url if is_mock_url(settings.webhook_url) else _host_only(settings.webhook_url),
            "webhook_is_mock": is_mock_url(settings.webhook_url),
            "webhook_signed": True,
            "webhook_timeout_seconds": settings.webhook_timeout_seconds,
            "webhook_attempts": settings.webhook_attempts,
            "quarantine_root": str(settings.quarantine_root),
            "console_url": settings.console_url,
            "env": settings.env,
            "telemetry": "simulated",
        },
    }


@router.get("")
def get_all(db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> dict:
    return _payload(db, settings)


@router.put("/{section}", dependencies=[Depends(require_api_key)])
def put_section(section: str, body: SettingsPut = Body(...), db: Session = Depends(get_db),
                settings: Settings = Depends(get_settings)) -> dict:
    if section not in settings_service.SCHEMAS:
        raise HTTPException(404, f"unknown settings section {section}")
    try:
        settings_service.save(db, settings, section, body.value, actor=f"analyst:{body.actor or 'console'}")
    except settings_service.InvalidSettings as exc:
        db.rollback()
        raise HTTPException(422, {"message": str(exc), "details": exc.details}) from None
    db.commit()
    return _payload(db, settings)
