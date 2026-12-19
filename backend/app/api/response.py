"""Manual response actions (docs/api.md POST /response/{alert_id}) and the mock webhook receiver."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_api_key
from app.config import Settings, get_settings
from app.database import get_db
from app.models import Alert, AlertStatus
from app.response.engine import NotAllowed, NothingToDo, ResponseEngine
from app.response.webhook import MOCK, SIGNATURE_HEADER
from app.schemas.alert import ACTOR
from app.services import settings as settings_service

router = APIRouter(prefix="/response", tags=["response"])
mock_router = APIRouter(prefix="/mock", tags=["mock"])


class ManualResponse(BaseModel):
    action: Literal["quarantine_flag", "soc_webhook"]
    reason: str = Field(min_length=3, max_length=500)
    actor: str | None = Field(default=None, pattern=ACTOR)


@router.post("/{alert_id}", dependencies=[Depends(require_api_key)])
def run_response(alert_id: str, body: ManualResponse, db: Session = Depends(get_db),
                 settings: Settings = Depends(get_settings)) -> dict:
    """Run, retry (failed) or approve (pending_approval) one action. Reuses the idempotency key."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, f"alert {alert_id} not found")
    if alert.status == AlertStatus.RESOLVED:
        raise HTTPException(409, "the alert is resolved; reopen it first")
    try:
        row = ResponseEngine(db, settings).run_manual(alert, body.action, actor=f"analyst:{body.actor or 'console'}",
                                                      reason=body.reason.strip())
    except NotAllowed as exc:
        db.rollback()
        raise HTTPException(403, str(exc)) from None
    except NothingToDo as exc:
        db.rollback()
        raise HTTPException(409, str(exc)) from None
    db.commit()
    return {"response_id": row.response_id, "alert_id": alert_id, "action": row.action, "status": row.status,
            "outcome": row.outcome, "attempts": row.attempts}


@mock_router.post("/webhook", status_code=202)
async def mock_webhook(request: Request, db: Session = Depends(get_db),
                       settings: Settings = Depends(get_settings)) -> dict:
    """Stand-in SOC endpoint. Verifies the signature and keeps the payload in memory."""
    body = await request.body()
    if len(body) > 64 * 1024:
        raise HTTPException(413, "payload too large")
    fail = settings_service.get(db, settings, "integrations").get("simulate_webhook_failure", False)
    status = MOCK.receive(body, request.headers.get(SIGNATURE_HEADER), secret=settings.resolve_webhook_secret(),
                          fail=fail)
    if status == 503:
        raise HTTPException(503, "simulated outage (Settings → Integrations)")
    if status == 401:
        raise HTTPException(401, "missing or invalid X-AgentSentinel-Signature")
    if status == 400:
        raise HTTPException(400, "body is not JSON")
    return {"received": True}


@mock_router.get("/webhook/received")
def mock_received() -> dict:
    """Payloads the mock accepted since the backend started (newest first, at most 100)."""
    return {"items": MOCK.items(), "simulated": True}
