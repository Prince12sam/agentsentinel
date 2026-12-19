import json

from sqlalchemy import select

from app.models import Agent, Event
from tests.conftest import AUTH, make_event

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def test_ingest_requires_api_key(client):
    resp = client.post("/api/v1/events/ingest", json=make_event())
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "unauthorized"
    resp = client.post("/api/v1/events/ingest", json=make_event(), headers={"X-API-Key": "wrong"})
    assert resp.status_code == 401


def test_ingest_accepts_then_flags_duplicates(client):
    first = client.post("/api/v1/events/ingest", json=make_event(), headers=AUTH)
    assert first.status_code == 202
    assert first.json() == {"event_id": "evt-test-001", "duplicate": False, "findings": [], "alerts": []}

    again = client.post("/api/v1/events/ingest", json=make_event(), headers=AUTH)
    assert again.status_code == 200
    assert again.json()["duplicate"] is True


def test_event_id_is_generated_when_absent(client):
    ev = make_event()
    del ev["event_id"]
    resp = client.post("/api/v1/events/ingest", json=ev, headers=AUTH)
    assert resp.status_code == 202
    assert resp.json()["event_id"].startswith("evt-")


def test_invalid_event_returns_field_errors(client):
    resp = client.post("/api/v1/events/ingest", json=make_event(event_type="nope"), headers=AUTH)
    assert resp.status_code == 422
    err = resp.json()["error"]
    assert err["code"] == "validation_error"
    assert err["details"][0]["loc"] == "event_type"


def test_malformed_json_is_400(client):
    resp = client.post(
        "/api/v1/events/ingest", content=b"{not json", headers={**AUTH, "Content-Type": "application/json"}
    )
    assert resp.status_code == 400


def test_oversized_body_is_413(client):
    body = json.dumps(make_event(details={"text": "x" * (1024 * 1024)}))
    resp = client.post("/api/v1/events/ingest", content=body, headers={**AUTH, "Content-Type": "application/json"})
    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "payload_too_large"


def test_secrets_never_reach_the_database(client):
    from app.database import session_scope

    ev = make_event(
        resource={"type": "file", "path": ".env"},
        details={"content_excerpt": f"AWS_ACCESS_KEY_ID={AWS_KEY}"},
    )
    assert client.post("/api/v1/events/ingest", json=ev, headers=AUTH).status_code == 202

    with session_scope() as s:
        row = s.get(Event, "evt-test-001")
        stored = json.dumps(row.normalized) + json.dumps(row.raw_event) + (row.resource_path or "")
        assert AWS_KEY not in stored
        assert "[REDACTED:aws:" in row.normalized["details"]["content_excerpt"]
        assert "[REDACTED:aws:" in row.raw_event["details"]["content_excerpt"]
        assert len(row.normalized["details"]["secret_fingerprints"]) == 1
        assert row.normalized["redactions"][0]["type"] == "aws"
        assert row.sensitivity == "high"


def test_enrichment_and_agent_inventory(client):
    from app.database import session_scope

    ev = make_event(
        event_type="api_request",
        action="send",
        resource={"type": "url", "path": "https://paste.example/api"},
        details={"method": "POST", "url": "https://paste.example/api"},
    )
    client.post("/api/v1/events/ingest", json=ev, headers=AUTH)
    ev2 = make_event(event_id="evt-test-002", timestamp="2026-12-01T10:05:00Z")
    client.post("/api/v1/events/ingest", json=ev2, headers=AUTH)

    with session_scope() as s:
        e1 = s.get(Event, "evt-test-001").normalized["enrichment"]
        e2 = s.get(Event, "evt-test-002").normalized["enrichment"]
        assert e1 == {
            "repo_criticality": "critical",
            "agent_first_seen": True,
            "destination_host": "paste.example",
            "destination_allowlisted": False,
            "sensitivity": "low",
        }
        assert e2["agent_first_seen"] is False
        agents = s.scalars(select(Agent)).all()
        assert [(a.agent_id, a.vendor) for a in agents] == [("agent-001", "Cursor")]


def test_bulk_ndjson_reports_bad_lines_and_keeps_good_ones(client):
    lines = [
        json.dumps(make_event(event_id="b1")),
        "{broken",
        json.dumps(make_event(event_id="b2", event_type="teleport")),
        "",
        json.dumps(make_event(event_id="b1")),  # duplicate within the batch
        json.dumps(make_event(event_id="b3")),
    ]
    resp = client.post(
        "/api/v1/events/bulk",
        content="\n".join(lines),
        headers={**AUTH, "Content-Type": "application/x-ndjson"},
    )
    assert resp.status_code == 202
    body = resp.json()
    assert body["accepted"] == 2
    assert body["duplicates"] == 1
    assert body["rejected"] == 2
    assert [e["line"] for e in body["errors"]] == [2, 3]
    assert "event_type" in body["errors"][1]["message"]


def test_bulk_json_array(client):
    events = [make_event(event_id=f"a{i}") for i in range(3)]
    resp = client.post("/api/v1/events/bulk", json=events, headers=AUTH)
    assert resp.status_code == 202
    assert resp.json()["accepted"] == 3


def test_bulk_rejects_too_many_events(client, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "max_batch_events", 2)
    events = [make_event(event_id=f"a{i}") for i in range(3)]
    resp = client.post("/api/v1/events/bulk", json=events, headers=AUTH)
    assert resp.status_code == 413
