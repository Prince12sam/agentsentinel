"""Milestone 4 API: triage, rule toggles, audit chain, agents, trends, hunting, cases, reports."""

import pytest

from tests.conftest import AUTH

API = "/api/v1"


@pytest.fixture()
def replayed(client):
    client.post(f"{API}/demo/replay", headers=AUTH)
    return client


def alert_by_rule(client, rule_id, severity=None):
    params = {"rule_id": rule_id}
    if severity:
        params["severity"] = severity
    return client.get(f"{API}/alerts", params=params).json()["items"][0]


# ----------------------------------------------------------------------------- triage


def test_patch_needs_api_key(replayed):
    a = alert_by_rule(replayed, "AS-005")
    r = replayed.patch(f"{API}/alerts/{a['alert_id']}", json={"status": "investigating", "reason": "x"})
    assert r.status_code == 401


def test_lifecycle_investigate_contain_resolve(replayed):
    # Critical alerts are contained automatically (milestone 5), so walk a high one by hand.
    a = alert_by_rule(replayed, "AS-003", "high")
    url = f"{API}/alerts/{a['alert_id']}"
    r = replayed.patch(url, headers=AUTH, json={"status": "investigating", "reason": "picking up", "actor": "sam",
                                                "assignee": "sam"})
    assert r.status_code == 200 and r.json()["status"] == "investigating" and r.json()["assignee"] == "sam"
    assert replayed.patch(url, headers=AUTH, json={"status": "contained", "reason": "blocked host"}).status_code == 200
    # resolving needs a disposition
    assert replayed.patch(url, headers=AUTH, json={"status": "resolved", "reason": "done"}).status_code == 422
    r = replayed.patch(url, headers=AUTH, json={"status": "resolved", "disposition": "true_positive",
                                                "reason": "key rotated"})
    assert r.status_code == 200 and r.json()["disposition"] == "true_positive"

    detail = replayed.get(url).json()
    actions = [e["action"] for e in detail["audit"]]
    assert actions[0] == "alert.created"
    assert actions.count("alert.status_changed") == 3 and "alert.assigned" in actions
    assert any(e["actor"] == "analyst:sam" for e in detail["audit"])

    summary = replayed.get(f"{API}/dashboard/summary").json()
    assert summary["by_status"]["resolved"] == 1 and summary["mttr_seconds"] is not None


def test_invalid_transitions_are_409(replayed):
    a = alert_by_rule(replayed, "AS-003", "high")
    url = f"{API}/alerts/{a['alert_id']}"
    # a true positive cannot be closed straight from the queue
    r = replayed.patch(url, headers=AUTH, json={"status": "resolved", "disposition": "true_positive", "reason": "x"})
    assert r.status_code == 409
    replayed.patch(url, headers=AUTH, json={"status": "contained", "reason": "x"})
    assert replayed.patch(url, headers=AUTH, json={"status": "open", "reason": "x"}).status_code == 409
    # every status change needs a reason
    assert replayed.patch(url, headers=AUTH, json={"status": "resolved", "disposition": "true_positive"}).status_code == 422


def test_false_positive_then_reopen(replayed):
    a = alert_by_rule(replayed, "AS-006")
    url = f"{API}/alerts/{a['alert_id']}"
    r = replayed.patch(url, headers=AUTH, json={"status": "resolved", "disposition": "false_positive",
                                                "reason": "approved maintenance"})
    assert r.status_code == 200
    rule = replayed.get(f"{API}/rules/AS-006").json()
    assert rule["false_positives"] == 1 and rule["false_positive_rate"] == 1.0
    r = replayed.patch(url, headers=AUTH, json={"status": "open", "reason": "new evidence"})
    assert r.status_code == 200 and r.json()["disposition"] is None


def test_audit_chain_is_valid_and_detects_tampering(replayed):
    a = alert_by_rule(replayed, "AS-003", "high")
    replayed.patch(f"{API}/alerts/{a['alert_id']}", headers=AUTH, json={"status": "investigating", "reason": "x"})
    body = replayed.get(f"{API}/audit").json()
    assert body["chain_valid"] is True and len(body["items"]) >= 10

    from app.database import session_scope
    from app.models import AuditLog

    with session_scope() as s:
        row = s.query(AuditLog).filter(AuditLog.action == "alert.status_changed",
                                       AuditLog.actor_type == "analyst").one()
        row.details = {**row.details, "reason": "edited"}
    body = replayed.get(f"{API}/audit").json()
    assert body["chain_valid"] is False


# ----------------------------------------------------------------------------- rules


def test_rule_detail_lists_signals_and_mitre(replayed):
    rule = replayed.get(f"{API}/rules/AS-004").json()
    names = {s["name"] for s in rule["signals"]}
    assert {"pipe_to_shell", "reverse_shell", "allowed_by_policy"} <= names
    assert any(s["mitigation"] for s in rule["signals"])
    assert rule["description"] and rule["last_hit"] is not None
    assert {"T1059.004", "T1105"} <= {m["technique_id"] for m in rule["mitre_mapping"]}


def test_disabled_rule_stops_firing(client):
    r = client.patch(f"{API}/rules/AS-004", headers=AUTH, json={"enabled": False})
    assert r.status_code == 422  # reason required
    r = client.patch(f"{API}/rules/AS-004", headers=AUTH, json={"enabled": False, "reason": "tuning"})
    assert r.status_code == 200 and r.json()["enabled"] is False
    client.post(f"{API}/demo/replay", headers=AUTH, json={"datasets": ["suspicious_shell"]})
    assert client.get(f"{API}/alerts", params={"rule_id": "AS-004"}).json()["total"] == 0
    audit = client.get(f"{API}/audit", params={"target_type": "rule"}).json()["items"]
    assert audit[0]["action"] == "rule.toggled" and audit[0]["details"]["reason"] == "tuning"


# ----------------------------------------------------------------------------- agents & trends


def test_agents_inventory_and_profile(replayed):
    items = replayed.get(f"{API}/agents").json()["items"]
    assert items and items[0]["risk_score"] == max(a["risk_score"] for a in items)
    total_open = sum(a["open_alerts"] for a in items)
    assert total_open == replayed.get(f"{API}/alerts", params=[("status", s) for s in
                                                                ("open", "investigating", "contained")]).json()["total"]
    top = items[0]
    profile = replayed.get(f"{API}/agents/{top['agent_id']}").json()
    assert len(profile["risk_trend"]) == 7 and profile["activity"]
    assert profile["risk_score"] == max(a["risk_score"] for a in profile["alerts"])
    assert replayed.get(f"{API}/agents/nope").status_code == 404


def test_trends_are_zero_filled_and_sum_to_totals(replayed):
    body = replayed.get(f"{API}/dashboard/trends", params={"metric": "alerts", "interval": "day",
                                                           "group_by": "severity"}).json()
    assert len(body["buckets"]) >= 30
    total = sum(v for s in body["series"] for _, v in s["points"])
    assert total == replayed.get(f"{API}/dashboard/summary").json()["alerts"]["total"]
    events = replayed.get(f"{API}/dashboard/trends", params={"metric": "events", "interval": "hour",
                                                             "from": "2026-01-01T00:00:00Z"})
    assert events.status_code == 400  # too many buckets
    assert replayed.get(f"{API}/dashboard/trends", params={"metric": "nope"}).status_code == 400


# ----------------------------------------------------------------------------- hunting


@pytest.mark.parametrize(
    ("hq", "check"),
    [
        ("type:shell_execution", lambda items: all(e["event_type"] == "shell_execution" for e in items)),
        ("type:file_read AND sensitivity:high", lambda items: all(e["sensitivity"] == "high" for e in items)),
        ("(type:api_request OR type:network_connection) AND NOT allowlisted:true",
         lambda items: items and all(e["event_type"] in ("api_request", "network_connection") for e in items)),
        ("has:alert", lambda items: len(items) > 0),
        ("path:.github/workflows/*", lambda items: all(e["resource_path"].startswith(".github/workflows/")
                                                        for e in items)),
        ('command:"| sh"', lambda items: items and all(e["event_type"] == "shell_execution" for e in items)),
    ],
)
def test_hunt_queries(replayed, hq, check):
    r = replayed.get(f"{API}/events", params={"hq": hq, "limit": 200})
    assert r.status_code == 200, r.text
    assert check(r.json()["items"])


def test_hunt_query_errors_are_400(replayed):
    for hq in ["(type:file_read", "nofield:x", "type:", "AND", "has:everything", "x" * 300]:
        assert replayed.get(f"{API}/events", params={"hq": hq}).status_code == 400, hq


def test_hunt_query_is_parameterised(replayed):
    r = replayed.get(f"{API}/events", params={"hq": "path:\"'; DROP TABLE events; --\""})
    assert r.status_code == 200 and r.json()["items"] == []
    assert replayed.get(f"{API}/events").json()["items"]


def test_event_stats(replayed):
    body = replayed.get(f"{API}/events/stats", params={"hq": "type:file_read"}).json()
    assert body["total"] == sum(f["count"] for f in body["facets"]["event_type"])
    assert [f["value"] for f in body["facets"]["event_type"]] == ["file_read"]
    assert sum(h["matched"] for h in body["histogram"]) == body["total"]
    assert sum(h["all"] for h in body["histogram"]) == 48


# ----------------------------------------------------------------------------- cases


def test_case_lifecycle(replayed):
    a = alert_by_rule(replayed, "AS-005")
    related = a["related_alert_ids"]
    r = replayed.post(f"{API}/investigations", headers=AUTH, json={"alert_ids": [a["alert_id"], *related],
                                                                    "owner": "sam"})
    assert r.status_code == 201
    case = r.json()
    assert case["case_id"] == "CASE-0001" and case["severity"] == "critical"
    assert case["alert_count"] == 1 + len(related) and case["scope"]["sessions"] and case["scope"]["fingerprints"]
    assert case["tasks"] and any(t["rule_id"] == "AS-005" for t in case["tasks"])

    url = f"{API}/investigations/{case['case_id']}"
    task = case["tasks"][0]["id"]
    r = replayed.patch(url, headers=AUTH, json={"status": "investigating", "note": "Rotating keys", "toggle_task": task,
                                                "actor": "sam"})
    body = r.json()
    assert body["status"] == "investigating" and body["notes"][0]["author"] == "sam" and body["tasks_done"] == 1
    replayed.patch(url, headers=AUTH, json={"status": "contained"})
    replayed.patch(url, headers=AUTH, json={"status": "closed"})
    assert replayed.patch(url, headers=AUTH, json={"status": "investigating"}).status_code == 409

    listing = replayed.get(f"{API}/investigations").json()
    assert listing["kpis"]["closed_30d"] == 1 and listing["kpis"]["avg_time_to_contain_seconds"] is not None
    assert replayed.post(f"{API}/investigations", headers=AUTH, json={"alert_ids": ["ALT-9999"]}).status_code == 422


# ----------------------------------------------------------------------------- reports


def test_report_metrics(replayed):
    a = alert_by_rule(replayed, "AS-006")
    replayed.patch(f"{API}/alerts/{a['alert_id']}", headers=AUTH,
                   json={"status": "resolved", "disposition": "false_positive", "reason": "approved"})
    body = replayed.get(f"{API}/reports/metrics").json()
    assert body["alerts"] == 9
    assert body["kpis"]["false_positive_rate"] == 1.0 and body["kpis"]["mtta_seconds"] is not None
    by_rule = {r["rule_id"]: r for r in body["false_positive_by_rule"]}
    assert by_rule["AS-006"]["false_positives"] == 1
    ack = body["sla"]["acknowledge"]["by_severity"]["high"]
    assert ack["met"] + ack["breached"] + ack["pending"] >= 1
    tactics = {t["tactic"] for t in body["coverage_by_tactic"]}
    assert {"Exfiltration", "Execution", "Initial Access"} <= tactics
    weekly = sum(v for s in body["alerts_over_time"]["series"] for _, v in s["points"])
    assert weekly == 9
    filtered = replayed.get(f"{API}/reports/metrics", params={"repository": a["repository"]}).json()
    assert 0 < filtered["alerts"] < 9
