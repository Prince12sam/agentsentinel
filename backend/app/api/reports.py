from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.services import reports as report_service
from app.services import settings as settings_service
from app.services.dashboard import DEFAULT_WINDOW
from app.services.trends import BadTrend

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/metrics")
def metrics(
    start: datetime | None = Query(default=None, alias="from"),
    end: datetime | None = Query(default=None, alias="to"),
    repository: str | None = None,
    agent_id: str | None = None,
    interval: str = Query(default="week", pattern="^(day|week)$"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    """SOC metrics: MTTD/MTTA/MTTR, SLA compliance, FP rate per rule, coverage by tactic, responses."""
    end = end or datetime.now(timezone.utc)
    start = start or end - DEFAULT_WINDOW
    if start > end:
        raise HTTPException(400, "'from' must be before 'to'")
    try:
        return report_service.build(db, start, end, repository=repository, agent_id=agent_id, interval=interval,
                                   sla_config=settings_service.get(db, settings, "sla"))
    except BadTrend as exc:
        raise HTTPException(400, str(exc)) from None
