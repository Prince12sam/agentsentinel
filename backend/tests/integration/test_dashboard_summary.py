from datetime import datetime, timedelta, timezone

from app.models import Agent, Alert, AlertEvent, Event


def test_empty_database_returns_zeros_not_illustrative_numbers(client):
    body = client.get("/api/v1/dashboard/summary").json()
    assert body["alerts"] == {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    assert body["by_status"] == {"open": 0, "investigating": 0, "contained": 0, "resolved": 0}
    assert body["by_category"] == {}
    assert body["events_ingested"] == 0
    assert body["findings"] == 0
    assert body["mttd_seconds"] is None
    assert body["mttr_seconds"] is None
    assert body["false_positive_rate"] is None


def test_summary_is_computed_from_rows(client):
    from app.database import session_scope

    now = datetime.now(timezone.utc)
    with session_scope() as s:
        s.add(Agent(agent_id="agent-001", name="cursor"))
        s.flush()
        s.add(
            Event(
                event_id="evt-1",
                timestamp=now,
                agent_id="agent-001",
                event_type="file_read",
                repository="payments-api",
                ingest_hash="h1",
                received_at=now - timedelta(seconds=4),
            )
        )
        s.add(
            Alert(
                alert_id="ALT-0001",
                rule_id="AS-005",
                title="Potential Secret Exfiltration",
                category="data_exfiltration",
                severity="critical",
                confidence=100,
                risk_score=100,
                agent_id="agent-001",
                dedup_key="AS-005|session-100|.env",
                first_event_at=now - timedelta(seconds=4),
                created_at=now,
            )
        )
        s.add(
            Alert(
                alert_id="ALT-0002",
                rule_id="AS-005",
                title="Resolved one",
                category="data_exfiltration",
                severity="medium",
                confidence=45,
                risk_score=40,
                status="resolved",
                disposition="false_positive",
                dedup_key="AS-005|session-101|x",
                first_event_at=now - timedelta(seconds=2),
                created_at=now - timedelta(minutes=10),
                resolved_at=now,
            )
        )
        s.flush()
        s.add(AlertEvent(alert_id="ALT-0001", event_id="evt-1", sequence=1))

    body = client.get("/api/v1/dashboard/summary").json()
    assert body["alerts"]["total"] == 2
    assert body["alerts"]["critical"] == 1
    assert body["alerts"]["medium"] == 1
    assert body["by_category"] == {"data_exfiltration": 2}
    assert body["by_status"]["open"] == 1
    assert body["by_status"]["resolved"] == 1
    assert body["agents"] == {"monitored": 1, "high_risk": 1}
    assert body["repositories"] == 1
    assert body["events_ingested"] == 1
    assert body["rules"] == {"enabled": 6, "triggered": 1}  # six rules are seeded at startup
    assert body["false_positive_rate"] == 1.0
    assert body["mttr_seconds"] == 600.0
    assert body["mttd_seconds"] == 4.0  # alert created 4 s after its evidence was ingested


def test_inverted_time_range_is_rejected(client):
    resp = client.get(
        "/api/v1/dashboard/summary",
        params={"from": "2026-12-10T00:00:00Z", "to": "2026-12-01T00:00:00Z"},
    )
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "bad_request"
