"""Milestone 5: automated response, idempotency, webhook failure, manual actions, settings, agent suspend."""

import pytest

from tests.conftest import AUTH

API = "/api/v1"


@pytest.fixture()
def replayed(client):
    assert client.post(f"{API}/demo/replay", headers=AUTH).status_code == 202
    return client


def alerts(client, **params):
    return client.get(f"{API}/alerts", params={"limit": 100, **params}).json()["items"]


def responses(client):
    out = []
    for a in alerts(client):
        out += [{**r, "alert_id": a["alert_id"]} for r in client.get(f"{API}/alerts/{a['alert_id']}").json()["responses"]]
    return out


def put(client, section, value):
    return client.put(f"{API}/settings/{section}", headers=AUTH, json={"value": value, "actor": "sam"})


# ----------------------------------------------------------------------------- automatic response


def test_critical_alerts_are_contained_automatically(replayed):
    crit = alerts(replayed, severity="critical")
    assert crit and all(a["status"] == "contained" for a in crit)
    for a in alerts(replayed):
        if a["severity"] != "critical":
            assert a["status"] == "open"

    detail = replayed.get(f"{API}/alerts/{crit[0]['alert_id']}").json()
    contained = [e for e in detail["audit"] if e["action"] == "alert.status_changed"]
    assert contained and contained[0]["actor"] == "system" and contained[0]["details"]["to"] == "contained"
    actions = {r["action"]: r for r in detail["responses"] if r["severity"] == "critical"}
    assert set(actions) == {"quarantine_flag", "soc_webhook", "audit_log"}
    assert all(r["status"] == "succeeded" for r in actions.values())

    report = replayed.get(f"{API}/reports/metrics").json()
    assert report["kpis"]["automated_containment_rate"] == 1.0


def test_policy_by_severity(replayed):
    by_alert: dict[str, set] = {}
    for r in responses(replayed):
        by_alert.setdefault((r["alert_id"], r["severity"]), set()).add(r["action"])
    for (alert_id, sev), acts in by_alert.items():
        if sev == "medium":
            assert acts == {"audit_log", "analyst_queue"}, alert_id
        if sev == "high":
            assert acts == {"soc_webhook", "audit_log"}, alert_id


def test_double_replay_produces_no_duplicate_actions(replayed):
    before = responses(replayed)
    received = len(replayed.get("/mock/webhook/received").json()["items"])
    assert replayed.post(f"{API}/demo/replay", headers=AUTH).status_code == 202
    after = responses(replayed)
    assert len(after) == len(before)
    assert sorted((r["response_id"], r["attempts"]) for r in after) == sorted(
        (r["response_id"], r["attempts"]) for r in before)
    assert len(replayed.get("/mock/webhook/received").json()["items"]) == received


def test_webhook_payload_is_signed_and_has_no_evidence(replayed):
    items = replayed.get("/mock/webhook/received").json()["items"]
    assert items and all(i["signature_valid"] for i in items)
    payload = items[0]["payload"]
    assert {"alert_id", "rule_id", "severity", "url", "sent_at"} <= set(payload)
    assert "evidence" not in payload and "evidence_snippet" not in payload and payload["url"].startswith("http://localhost:5173/alerts/")


def test_mock_endpoint_rejects_bad_signature(client):
    r = client.post("/mock/webhook", content=b'{"a":1}', headers={"X-AgentSentinel-Signature": "sha256=00"})
    assert r.status_code == 401

    from app.response.webhook import sign

    r = client.post("/mock/webhook", content=b'{"a":1}',
                    headers={"X-AgentSentinel-Signature": sign("test-webhook-secret", b'{"a":1}')})
    assert r.status_code == 202


# ----------------------------------------------------------------------------- failure handling


def test_webhook_outage_is_recorded_not_raised_then_retried(client):
    assert put(client, "integrations", {"simulate_webhook_failure": True}).status_code == 200
    assert client.post(f"{API}/demo/replay", headers=AUTH).status_code == 202

    hooks = [r for r in responses(client) if r["action"] == "soc_webhook"]
    assert hooks and all(r["status"] == "failed" and r["attempts"] == 3 for r in hooks)
    # a failed webhook does not block quarantine or containment
    assert all(a["status"] == "contained" for a in alerts(client, severity="critical"))
    audit = client.get(f"{API}/audit", params={"limit": 500}).json()
    assert any(e["action"] == "response.failed" for e in audit["items"]) and audit["chain_valid"]

    # a replay does not retry failures automatically
    client.post(f"{API}/demo/replay", headers=AUTH)
    assert all(r["attempts"] == 3 for r in responses(client) if r["action"] == "soc_webhook")

    # an analyst retries once the outage is over; the same row is reused
    put(client, "integrations", {"simulate_webhook_failure": False})
    target = hooks[0]
    r = client.post(f"{API}/response/{target['alert_id']}", headers=AUTH,
                    json={"action": "soc_webhook", "reason": "endpoint back up", "actor": "sam"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "succeeded" and body["attempts"] == 4
    assert body["response_id"] == target["response_id"]
    same = [x for x in responses(client) if x["response_id"] == target["response_id"]]
    assert len(same) == 1 and same[0]["status"] == "succeeded"

# ----------------------------------------------------------------------------- manual actions


def test_manual_action_rules(replayed):
    high = alerts(replayed, severity="high")[0]
    url = f"{API}/response/{high['alert_id']}"
    body = {"action": "quarantine_flag", "reason": "analyst decision", "actor": "sam"}
    assert replayed.post(url, json=body).status_code == 401
    assert replayed.post(url, headers=AUTH, json={**body, "action": "audit_log"}).status_code == 422
    assert replayed.post(url, headers=AUTH, json={**body, "reason": ""}).status_code == 422
    r = replayed.post(url, headers=AUTH, json=body)
    assert r.status_code == 200 and r.json()["status"] == "succeeded"
    # already done at this severity
    assert replayed.post(url, headers=AUTH, json=body).status_code == 409
    # a manual quarantine does not change the alert status; the analyst decides
    assert replayed.get(f"{API}/alerts/{high['alert_id']}").json()["status"] == "open"
    assert replayed.post(f"{API}/response/ALT-9999", headers=AUTH, json=body).status_code == 404

    # manual_allowed is enforced
    policy = replayed.get(f"{API}/settings").json()["sections"]["response"]
    assert put(replayed, "response", {**policy, "manual_allowed": ["soc_webhook"]}).status_code == 200
    other = alerts(replayed, severity="medium")[0]
    r = replayed.post(f"{API}/response/{other['alert_id']}", headers=AUTH, json=body)
    assert r.status_code == 403


def test_quarantine_needs_approval_when_configured(client):
    policy = client.get(f"{API}/settings").json()["sections"]["response"]
    assert put(client, "response", {**policy, "require_approval_for_quarantine": True}).status_code == 200
    client.post(f"{API}/demo/replay", headers=AUTH)
    crit = alerts(client, severity="critical")
    assert crit and all(a["status"] == "open" for a in crit)
    pending = [r for r in responses(client) if r["action"] == "quarantine_flag"]
    assert pending and all(r["status"] == "pending_approval" for r in pending)

    a = crit[0]["alert_id"]
    r = client.post(f"{API}/response/{a}", headers=AUTH,
                    json={"action": "quarantine_flag", "reason": "approved", "actor": "sam"})
    assert r.status_code == 200 and r.json()["status"] == "succeeded"
    assert client.get(f"{API}/alerts/{a}").json()["status"] == "contained"


# ----------------------------------------------------------------------------- settings


def test_settings_validate_and_audit(client):
    body = client.get(f"{API}/settings").json()
    assert set(body["sections"]) == {"detection", "sla", "allowlists", "response", "integrations"}
    assert "secret" not in str(body["environment"]).lower() or body["environment"]["webhook_signed"] is True
    assert "test-webhook-secret" not in str(body)

    assert client.put(f"{API}/settings/detection", json={"value": {}}).status_code == 401
    assert put(client, "nope", {}).status_code == 404
    assert put(client, "detection", {"alert_min_confidence": 500, "correlation_window_seconds": 900}).status_code == 422
    assert put(client, "allowlists", {"egress_hosts": ["*"]}).status_code == 422
    bad_policy = {**body["sections"]["response"]}
    bad_policy["severities"] = {**bad_policy["severities"], "low": {"actions": [], "set_status": None}}
    assert put(client, "response", bad_policy).status_code == 422

    r = put(client, "sla", {**body["sections"]["sla"], "target": 0.95})
    assert r.status_code == 200 and r.json()["sections"]["sla"]["target"] == 0.95
    audit = client.get(f"{API}/audit", params={"limit": 50}).json()["items"]
    change = next(e for e in audit if e["action"] == "settings.changed")
    assert change["actor"] == "analyst:sam" and change["target_id"] == "sla"
    assert change["details"]["before"]["target"] == 0.9 and change["details"]["after"]["target"] == 0.95
    assert client.get(f"{API}/reports/metrics").json()["sla"]["acknowledge"]["target"] == 0.95


def test_detection_threshold_setting_applies(client):
    put(client, "detection", {"alert_min_confidence": 100, "correlation_window_seconds": 900})
    client.post(f"{API}/demo/replay", headers=AUTH)
    baseline = len(alerts(client))
    put(client, "detection", {"alert_min_confidence": 30, "correlation_window_seconds": 900})
    client.post(f"{API}/demo/replay", headers=AUTH, json={"reset": True})
    assert len(alerts(client)) > baseline


def test_allowlist_setting_applies_to_detection(client):
    from app.detection import policy

    assert policy.is_egress_allowlisted("paste.example") is False
    hosts = client.get(f"{API}/settings").json()["sections"]["allowlists"]["egress_hosts"]
    assert put(client, "allowlists", {"egress_hosts": [*hosts, "paste.example"]}).status_code == 200
    assert policy.is_egress_allowlisted("paste.example") is True


# ----------------------------------------------------------------------------- agents


def test_suspend_and_resume_agent(replayed):
    agent = replayed.get(f"{API}/agents").json()["items"][0]["agent_id"]
    url = f"{API}/agents/{agent}"
    assert replayed.patch(url, json={"status": "suspended", "reason": "x" * 5}).status_code == 401
    assert replayed.patch(url, headers=AUTH, json={"status": "suspended"}).status_code == 422
    r = replayed.patch(url, headers=AUTH, json={"status": "suspended", "reason": "under investigation", "actor": "sam"})
    assert r.status_code == 200 and r.json()["status"] == "suspended"
    r = replayed.patch(url, headers=AUTH, json={"status": "active", "reason": "cleared", "actor": "sam"})
    assert r.json()["status"] == "active"
    actions = [e["action"] for e in replayed.get(f"{API}/audit", params={"limit": 20}).json()["items"]]
    assert "agent.suspended" in actions and "agent.resumed" in actions
    assert replayed.patch(f"{API}/agents/nope", headers=AUTH,
                          json={"status": "active", "reason": "abc"}).status_code == 404


# ----------------------------------------------------------------------------- first start


def test_demo_seeds_once_on_empty_database(settings_env, monkeypatch):
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.main import create_app

    monkeypatch.setenv("DEMO_SEED_ON_START", "true")
    get_settings.cache_clear()
    with TestClient(create_app()) as c:
        first = c.get(f"{API}/alerts", params={"limit": 100}).json()["items"]
        assert len(first) == 9 and all(a["status"] == "contained" for a in first if a["severity"] == "critical")
    with TestClient(create_app()) as c:  # restart: not empty any more, nothing replayed twice
        assert len(c.get(f"{API}/alerts", params={"limit": 100}).json()["items"]) == 9
        assert c.get(f"{API}/audit").json()["chain_valid"] is True


def test_automatic_containment_is_not_an_acknowledgement(replayed):
    kpis = replayed.get(f"{API}/reports/metrics").json()["kpis"]
    assert kpis["automated_containment_rate"] == 1.0
    assert kpis["mtta_critical_seconds"] is None  # nobody has looked at them yet
    crit = alerts(replayed, severity="critical")[0]["alert_id"]
    replayed.patch(f"{API}/alerts/{crit}", headers=AUTH, json={"assignee": "sam", "actor": "sam"})
    assert replayed.get(f"{API}/reports/metrics").json()["kpis"]["mtta_critical_seconds"] is not None
