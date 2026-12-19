from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.deps import get_pipeline, require_api_key
from app.config import Settings, get_settings
from app.database import get_db
from app.ingestion import collector
from app.ingestion.pipeline import IngestPipeline
from app.ingestion.validator import EventValidationError
from app.models import Event
from app.schemas.event import BulkResponse, EventDetail, EventOut, EventPage, IngestResponse
from app.services import events as event_service
from app.services.hunt_query import HuntQueryError

router = APIRouter(prefix="/events", tags=["events"])


async def _read_body(request: Request, settings: Settings) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > settings.max_body_bytes:
        raise HTTPException(413, f"body exceeds {settings.max_body_bytes} bytes")
    body = await request.body()
    try:
        collector.check_size(body, settings.max_body_bytes)
    except collector.PayloadTooLarge as exc:
        raise HTTPException(413, str(exc)) from None
    return body


@router.post(
    "/ingest",
    status_code=202,
    response_model=IngestResponse,
    dependencies=[Depends(require_api_key)],
    responses={200: {"description": "Duplicate event; nothing was processed"}},
)
async def ingest(
    request: Request,
    pipeline: IngestPipeline = Depends(get_pipeline),
    settings: Settings = Depends(get_settings),
):
    body = await _read_body(request, settings)
    try:
        payload = await run_in_threadpool(collector.parse_single, body)
    except collector.MalformedPayload as exc:
        raise HTTPException(400, str(exc)) from None
    # The pipeline is synchronous (redaction, detection, SQLite); run it off the event loop so one large
    # request cannot stall every other request on the worker.
    try:
        outcome = await run_in_threadpool(pipeline.ingest, payload)
    except EventValidationError as exc:
        raise HTTPException(422, {"message": "Event failed schema validation", "details": exc.errors}) from None
    await run_in_threadpool(pipeline.db.commit)
    resp = IngestResponse(
        event_id=outcome.event_id, duplicate=outcome.duplicate, findings=outcome.findings, alerts=outcome.alerts
    )
    return JSONResponse(status_code=200 if outcome.duplicate else 202, content=resp.model_dump())


@router.post("/bulk", status_code=202, response_model=BulkResponse, dependencies=[Depends(require_api_key)])
async def bulk(
    request: Request,
    pipeline: IngestPipeline = Depends(get_pipeline),
    settings: Settings = Depends(get_settings),
) -> BulkResponse:
    body = await _read_body(request, settings)
    try:
        items, parse_errors = await run_in_threadpool(
            collector.parse_batch, body, request.headers.get("content-type", ""), settings.max_batch_events
        )
    except collector.PayloadTooLarge as exc:
        raise HTTPException(413, str(exc)) from None
    except collector.MalformedPayload as exc:
        raise HTTPException(400, str(exc)) from None
    outcome = await run_in_threadpool(pipeline.ingest_many, items)
    outcome.errors = sorted(parse_errors + outcome.errors, key=lambda e: e["line"])
    return BulkResponse(**outcome.as_dict())


def event_query(
    agent_id: str | None = None,
    user: str | None = None,
    session_id: str | None = None,
    repository: str | None = None,
    event_type: list[str] | None = Query(default=None),
    sensitivity: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    has_alert: bool | None = None,
    hq: str | None = Query(default=None, max_length=2000, description="Hunting query, e.g. "
                           "`type:api_request AND NOT allowlisted:true` (see services/hunt_query.py)"),
    start: datetime | None = Query(default=None, alias="from"),
    end: datetime | None = Query(default=None, alias="to"),
) -> event_service.EventQuery:
    if start and end and start > end:
        raise HTTPException(400, "'from' must be before 'to'")
    return event_service.EventQuery(
        agent_id=agent_id, user=user, session_id=session_id, repository=repository, event_type=event_type,
        sensitivity=sensitivity, q=q, has_alert=has_alert, hq=hq, start=start, end=end,
    )


@router.get("", response_model=EventPage)
def list_events(
    query: event_service.EventQuery = Depends(event_query),
    limit: int = Query(default=50, ge=1, le=event_service.MAX_LIMIT),
    cursor: str | None = None,
    db: Session = Depends(get_db),
) -> EventPage:
    query.limit, query.cursor = limit, cursor
    try:
        rows, next_cursor = event_service.search(db, query)
    except (event_service.InvalidCursor, HuntQueryError) as exc:
        raise HTTPException(400, str(exc)) from None
    return EventPage(items=[EventOut.model_validate(r) for r in rows], next_cursor=next_cursor)


@router.get("/stats")
def event_stats(query: event_service.EventQuery = Depends(event_query), db: Session = Depends(get_db)) -> dict:
    """Facet counts and an events-over-time histogram for the hunting screen."""
    try:
        return event_service.stats(db, query)
    except HuntQueryError as exc:
        raise HTTPException(400, str(exc)) from None


@router.get("/{event_id}", response_model=EventDetail)
def get_event(event_id: str, db: Session = Depends(get_db)) -> EventDetail:
    event = db.get(Event, event_id)
    if event is None:
        raise HTTPException(404, f"event {event_id} not found")
    return EventDetail.model_validate(event)
