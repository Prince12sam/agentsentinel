import secrets

from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.detection.engine import DetectionEngine
from app.ingestion.pipeline import IngestPipeline
from app.response.engine import ResponseEngine
from app.services import settings as settings_service


def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    settings: Settings = Depends(get_settings),
) -> None:
    """Write endpoints need the shared key (docs/api.md, conventions)."""
    if not x_api_key or not secrets.compare_digest(x_api_key, settings.api_key):
        raise HTTPException(status_code=401, detail="Missing or invalid X-API-Key header")


def get_pipeline(db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> IngestPipeline:
    return build_pipeline(db, settings)


def build_pipeline(db: Session, settings: Settings) -> IngestPipeline:
    """Ingest → detect → respond, with detection thresholds from Settings."""
    detection = settings_service.get(db, settings, "detection")
    return IngestPipeline(
        db,
        salt=settings.resolve_fingerprint_salt(),
        max_future_skew_seconds=settings.max_future_skew_seconds,
        engine=DetectionEngine(
            db,
            window_seconds=detection["correlation_window_seconds"],
            min_confidence=detection["alert_min_confidence"],
            responder=ResponseEngine(db, settings),
        ),
    )
