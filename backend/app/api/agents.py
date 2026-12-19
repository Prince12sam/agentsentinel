from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_api_key
from app.database import get_db
from app.models import Agent
from app.schemas.alert import ACTOR
from app.services import agents as agent_service
from app.services import audit

router = APIRouter(prefix="/agents", tags=["agents"])


@router.get("")
def list_agents(db: Session = Depends(get_db)) -> dict:
    """Inventory with risk (highest risk score among the agent's unresolved alerts)."""
    return {"items": agent_service.inventory(db)}


@router.get("/{agent_id}")
def get_agent(agent_id: str, db: Session = Depends(get_db)) -> dict:
    profile = agent_service.profile(db, agent_id)
    if profile is None:
        raise HTTPException(404, f"agent {agent_id} not found")
    return profile


class AgentPatch(BaseModel):
    status: Literal["active", "suspended"]
    reason: str = Field(min_length=3, max_length=500)
    actor: str | None = Field(default=None, pattern=ACTOR)


@router.patch("/{agent_id}", dependencies=[Depends(require_api_key)])
def patch_agent(agent_id: str, body: AgentPatch, db: Session = Depends(get_db)) -> dict:
    """Suspend or resume an agent. Simulated: AgentSentinel records the decision and shows it in the console;
    it has no control channel to a real agent in v0.1."""
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(404, f"agent {agent_id} not found")
    if agent.status != body.status:
        audit.record(db, action="agent.suspended" if body.status == "suspended" else "agent.resumed",
                     target_type="agent", target_id=agent_id, actor=f"analyst:{body.actor or 'console'}",
                     details={"from": agent.status, "to": body.status, "reason": body.reason.strip(),
                              "simulated": True})
        agent.status = body.status
        db.commit()
    return agent_service.profile(db, agent_id)
