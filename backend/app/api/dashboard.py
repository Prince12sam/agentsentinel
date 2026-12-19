from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.dashboard import DashboardSummary
from app.services.alerts import mitre_frequency
from app.services import trends as trend_service
from app.services.dashboard import DEFAULT_WINDOW, build_summary

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def summary(
    start: datetime | None = Query(default=None, alias="from"),
    end: datetime | None = Query(default=None, alias="to"),
    db: Session = Depends(get_db),
) -> DashboardSummary:
    if start and end and start > end:
        raise HTTPException(status_code=400, detail="'from' must be before 'to'")
    return build_summary(db, start, end)


@router.get("/mitre")
def mitre(
    start: datetime | None = Query(default=None, alias="from"),
    end: datetime | None = Query(default=None, alias="to"),
    db: Session = Depends(get_db),
) -> dict:
    """Technique frequency across alerts in the period (mappings verified against ATT&CK v20 / ATLAS 5.6.0)."""
    end = end or datetime.now(timezone.utc)
    start = start or end - DEFAULT_WINDOW
    return {"techniques": mitre_frequency(db, start, end)}


@router.get("/trends")
def trends(
    metric: str = "alerts",
    interval: str = "day",
    group_by: str = "none",
    start: datetime | None = Query(default=None, alias="from"),
    end: datetime | None = Query(default=None, alias="to"),
    db: Session = Depends(get_db),
) -> dict:
    """Zero-filled time series. metric: alerts | resolved | events | mttr; interval: hour | day | week."""
    end = end or datetime.now(timezone.utc)
    start = start or end - DEFAULT_WINDOW
    if start > end:
        raise HTTPException(status_code=400, detail="'from' must be before 'to'")
    try:
        return trend_service.series(db, metric=metric, interval=interval, group_by=group_by, start=start, end=end)
    except trend_service.BadTrend as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
