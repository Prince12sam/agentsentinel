from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_api_key
from app.database import get_db
from app.models import Investigation
from app.schemas.alert import ACTOR
from app.services import investigations as case_service
from app.services.triage import Conflict, Invalid

router = APIRouter(prefix="/investigations", tags=["investigations"])
NAME = r"^[A-Za-z0-9._@ -]{0,64}$"


class CaseCreate(BaseModel):
    title: str | None = Field(default=None, max_length=256)
    alert_ids: list[str] = Field(default_factory=list, max_length=100)
    owner: str | None = Field(default=None, pattern=NAME)
    actor: str | None = Field(default=None, pattern=ACTOR)


class CasePatch(BaseModel):
    status: str | None = None
    owner: str | None = Field(default=None, pattern=NAME)
    title: str | None = Field(default=None, max_length=256)
    add_alert_ids: list[str] | None = Field(default=None, max_length=100)
    remove_alert_ids: list[str] | None = Field(default=None, max_length=100)
    note: str | None = Field(default=None, max_length=4000)
    add_task: str | None = Field(default=None, max_length=300)
    toggle_task: str | None = Field(default=None, max_length=16)
    reason: str | None = Field(default=None, max_length=500)
    actor: str | None = Field(default=None, pattern=ACTOR)


@router.get("")
def list_cases(
    status: list[str] | None = Query(default=None),
    severity: list[str] | None = Query(default=None),
    owner: str | None = None,
    db: Session = Depends(get_db),
) -> dict:
    return case_service.search(db, status=status, owner=owner, severity=severity)


@router.post("", status_code=201, dependencies=[Depends(require_api_key)])
def create_case(body: CaseCreate, db: Session = Depends(get_db)) -> dict:
    actor = body.actor or "console"
    try:
        case = case_service.create(db, title=body.title, alert_ids=body.alert_ids, owner=body.owner,
                                   actor=f"analyst:{actor}")
    except Invalid as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from None
    db.commit()
    return case_service.detail(db, case)


@router.get("/{case_id}")
def get_case(case_id: str, db: Session = Depends(get_db)) -> dict:
    case = db.get(Investigation, case_id)
    if case is None:
        raise HTTPException(404, f"case {case_id} not found")
    return case_service.detail(db, case)


@router.patch("/{case_id}", dependencies=[Depends(require_api_key)])
def patch_case(case_id: str, body: CasePatch, db: Session = Depends(get_db)) -> dict:
    case = db.get(Investigation, case_id)
    if case is None:
        raise HTTPException(404, f"case {case_id} not found")
    actor = body.actor or "console"
    try:
        case_service.update(
            db, case, actor=f"analyst:{actor}", author=actor, status=body.status, owner=(body.owner or "").strip(),
            owner_set="owner" in body.model_fields_set, title=body.title, add_alert_ids=body.add_alert_ids,
            remove_alert_ids=body.remove_alert_ids, note=body.note, add_task=body.add_task,
            toggle_task=body.toggle_task, reason=body.reason,
        )
    except Conflict as exc:
        db.rollback()
        raise HTTPException(409, str(exc)) from None
    except Invalid as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from None
    db.commit()
    return case_service.detail(db, case)
