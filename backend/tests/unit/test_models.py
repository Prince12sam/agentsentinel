from datetime import datetime, timezone

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from app.models import Agent, Alert, Event, Response, Rule

EXPECTED_TABLES = {
    "agents",
    "users",
    "events",
    "rules",
    "findings",
    "alerts",
    "alert_events",
    "responses",
    "audit_logs",
}


def _seed(db):
    db.add(Agent(agent_id="agent-001", name="cursor"))
    db.add(Rule(rule_id="AS-001", name="r", category="prompt_injection", severity="high"))
    db.flush()


def _alert(alert_id: str, status: str = "open") -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id="AS-001",
        title="t",
        category="prompt_injection",
        severity="high",
        confidence=80,
        risk_score=60,
        status=status,
        dedup_key="AS-001|session-1|README.md",
    )


def test_all_tables_exist(db):
    assert EXPECTED_TABLES <= set(inspect(db.get_bind()).get_table_names())


def test_event_ingest_hash_is_unique(db):
    _seed(db)
    now = datetime.now(timezone.utc)
    db.add(Event(event_id="e1", timestamp=now, agent_id="agent-001", event_type="file_read", ingest_hash="same"))
    db.add(Event(event_id="e2", timestamp=now, agent_id="agent-001", event_type="file_read", ingest_hash="same"))
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()


def test_event_requires_known_agent(db):
    db.add(
        Event(
            event_id="e1",
            timestamp=datetime.now(timezone.utc),
            agent_id="ghost",
            event_type="file_read",
            ingest_hash="h",
        )
    )
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()


def test_only_one_unresolved_alert_per_dedup_key(db):
    _seed(db)
    db.add(_alert("ALT-0001"))
    db.flush()
    db.add(_alert("ALT-0002"))
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()


def test_resolved_alerts_may_share_dedup_key(db):
    _seed(db)
    db.add(_alert("ALT-0001", status="resolved"))
    db.add(_alert("ALT-0002", status="resolved"))
    db.add(_alert("ALT-0003", status="open"))
    db.flush()


def test_response_idempotency_key_is_unique(db):
    _seed(db)
    db.add(_alert("ALT-0001"))
    db.flush()
    db.add(Response(response_id="r1", alert_id="ALT-0001", action="audit_log", idempotency_key="k"))
    db.add(Response(response_id="r2", alert_id="ALT-0001", action="audit_log", idempotency_key="k"))
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()
