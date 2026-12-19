"""API-level regression tests for the security review findings."""

from __future__ import annotations

import threading

from sqlalchemy import func, select

from app.models import Event
from tests.conftest import AUTH, make_event


def _event_count() -> int:
    from app.database import session_scope

    with session_scope() as s:
        return s.scalar(select(func.count()).select_from(Event))


def test_reset_with_an_unknown_dataset_changes_nothing(client):
    assert client.post("/api/v1/demo/replay", headers=AUTH).status_code == 202
    before = _event_count()
    resp = client.post("/api/v1/demo/replay", headers=AUTH, json={"reset": True, "datasets": ["no-such-dataset"]})
    assert resp.status_code == 422
    assert _event_count() == before > 0


def test_replay_deduplicates_and_caps_the_dataset_list(client):
    name = client.get("/api/v1/demo/datasets").json()["datasets"][0]
    body = client.post("/api/v1/demo/replay", headers=AUTH, json={"datasets": [name, name, name]}).json()
    assert [d["dataset"] for d in body["datasets"]] == [name]
    assert client.post("/api/v1/demo/replay", headers=AUTH, json={"datasets": [name] * 51}).status_code == 422


def test_deeply_nested_json_is_a_400_not_a_500(client):
    for path in ("/api/v1/events/ingest", "/api/v1/events/bulk"):
        resp = client.post(path, headers={**AUTH, "Content-Type": "application/json"}, content=b"[" * 100_000)
        assert resp.status_code == 400, path


def test_secret_json_keys_never_reach_the_api(client):
    secret = "AKIAABCDEFGHIJKLMNOP"
    event = make_event(event_id="evt-key-secret", details={secret: "x"}, metadata={secret: 1})
    assert client.post("/api/v1/events/ingest", headers=AUTH, json=event).status_code == 202
    assert secret not in client.get("/api/v1/events/evt-key-secret").text


def test_settings_do_not_expose_a_real_webhook_url(client, monkeypatch):
    from app.config import get_settings

    monkeypatch.setenv("WEBHOOK_URL", "https://hooks.slack.com/services/T000/B000/s3cr3tT0k3nValue")
    get_settings.cache_clear()
    env = client.get("/api/v1/settings").json()["environment"]
    assert "s3cr3t" not in env["webhook_url"] and env["webhook_url"].startswith("https://hooks.slack.com/")
    assert env["webhook_is_mock"] is False


def test_health_reports_the_public_demo_flag(client, monkeypatch):
    from app.config import get_settings

    assert client.get("/api/v1/health").json()["public_demo"] is False
    monkeypatch.setenv("PUBLIC_DEMO", "true")
    get_settings.cache_clear()
    assert client.get("/api/v1/health").json()["public_demo"] is True


def test_concurrent_writes_keep_the_audit_chain_intact(client):
    client.post("/api/v1/demo/replay", headers=AUTH)
    alerts = [a["alert_id"] for a in client.get("/api/v1/alerts").json()["items"]]
    errors: list[int] = []

    def triage(alert_id: str, n: int) -> None:
        r = client.patch(f"/api/v1/alerts/{alert_id}", headers=AUTH,
                         json={"assignee": f"analyst{n}", "reason": "concurrency test"})
        if r.status_code != 200:
            errors.append(r.status_code)

    threads = [threading.Thread(target=triage, args=(a, i)) for i in range(3) for a in alerts]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    audit = client.get("/api/v1/audit", params={"action": "alert.assigned", "limit": 500}).json()
    assert client.get("/api/v1/audit").json()["chain_valid"] is True
    assert len(audit["items"]) >= len(threads)
