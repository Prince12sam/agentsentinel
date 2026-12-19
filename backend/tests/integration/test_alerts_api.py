import pytest

from tests.conftest import AUTH


@pytest.fixture()
def replayed(client):
    client.post("/api/v1/demo/replay", headers=AUTH)
    return client


def ids(resp):
    return [a["alert_id"] for a in resp.json()["items"]]


def test_default_sort_is_risk_then_recency(replayed):
    items = replayed.get("/api/v1/alerts").json()["items"]
    risks = [a["risk_score"] for a in items]
    assert risks == sorted(risks, reverse=True)


def test_filters_combine(replayed):
    crit = replayed.get("/api/v1/alerts", params={"severity": "critical"}).json()
    assert crit["total"] == 5
    both = replayed.get("/api/v1/alerts", params=[("severity", "critical"), ("category", "data_exfiltration")])
    assert [a["rule_id"] for a in both.json()["items"]] == ["AS-005"]
    assert replayed.get("/api/v1/alerts", params={"status": "resolved"}).json()["total"] == 0
    assert replayed.get("/api/v1/alerts", params={"q": "paste.example"}).json()["total"] >= 1


def test_pagination(replayed):
    page1 = replayed.get("/api/v1/alerts", params={"limit": 4}).json()
    page2 = replayed.get("/api/v1/alerts", params={"limit": 4, "cursor": page1["next_cursor"]}).json()
    page3 = replayed.get("/api/v1/alerts", params={"limit": 4, "cursor": page2["next_cursor"]}).json()
    seen = [a["alert_id"] for p in (page1, page2, page3) for a in p["items"]]
    assert len(seen) == len(set(seen)) == 9
    assert page3["next_cursor"] is None


def test_bad_sort_and_cursor_are_400(replayed):
    assert replayed.get("/api/v1/alerts", params={"sort": "-nope"}).status_code == 400
    assert replayed.get("/api/v1/alerts", params={"cursor": "%%%"}).status_code == 400


def test_alert_detail_has_timeline_findings_and_explainable_evidence(replayed):
    exfil = replayed.get("/api/v1/alerts", params={"rule_id": "AS-005"}).json()["items"][0]
    detail = replayed.get(f"/api/v1/alerts/{exfil['alert_id']}").json()
    assert detail["timeline"] and any(t["is_evidence"] for t in detail["timeline"])
    assert any(not t["is_evidence"] for t in detail["timeline"])  # whole session, not just evidence
    assert detail["findings"]
    for e in detail["evidence"]:
        assert {"event_id", "signal", "weight", "summary"} <= e.keys()
    assert detail["related_alerts"][0]["rule_id"] == "AS-002"
    assert replayed.get("/api/v1/alerts/ALT-9999").status_code == 404


def test_rules_endpoint_reports_hits(replayed):
    rules = replayed.get("/api/v1/rules").json()
    assert [r["rule_id"] for r in rules] == ["AS-001", "AS-002", "AS-003", "AS-004", "AS-005", "AS-006"]
    assert all(r["alerts"] >= 1 and r["enabled"] for r in rules)
    assert replayed.get("/api/v1/rules/AS-005").json()["mitre_mapping"][0]["technique_id"] == "T1567"
    assert replayed.get("/api/v1/rules/AS-999").status_code == 404
