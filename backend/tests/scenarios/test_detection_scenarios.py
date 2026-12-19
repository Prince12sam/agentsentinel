"""Milestone 3 gate: every dataset produces exactly its expected (rule_id, severity) set, and the
benign dataset produces zero alerts (docs/detection-logic.md §8, docs/event-schema.md §7)."""

import pytest

from tests.conftest import AUTH

EXPECTED = {
    "benign_events": set(),
    "prompt_injection": {("AS-001", "critical"), ("AS-004", "critical")},
    "secret_exposure": {("AS-002", "critical")},
    "dependency_confusion": {("AS-003", "high"), ("AS-003", "medium")},
    "suspicious_shell": {("AS-004", "critical")},
    "data_exfiltration": {("AS-002", "medium"), ("AS-005", "critical")},
    "malicious_git_activity": {("AS-006", "high")},
}


def replay(client, *datasets):
    resp = client.post("/api/v1/demo/replay", json={"datasets": list(datasets)}, headers=AUTH)
    assert resp.status_code == 202, resp.text
    return resp.json()


def alert_set(client):
    items = client.get("/api/v1/alerts", params={"limit": 200}).json()["items"]
    return {(a["rule_id"], a["severity"]) for a in items}


@pytest.mark.parametrize("dataset", sorted(EXPECTED))
def test_dataset_produces_expected_alerts(client, dataset):
    # Benign traffic is replayed first so "first seen" destinations behave as in a real environment.
    replay(client, "benign_events")
    assert alert_set(client) == set()
    replay(client, dataset)
    assert alert_set(client) == EXPECTED[dataset]


def test_full_replay_is_the_union_of_scenarios(client):
    replay(client)
    items = client.get("/api/v1/alerts", params={"limit": 200}).json()["items"]
    assert len(items) == sum(len(v) for v in EXPECTED.values()) == 9
    by_rule = {}
    for a in items:
        by_rule.setdefault(a["rule_id"], set()).add(a["severity"])
    assert by_rule == {"AS-001": {"critical"}, "AS-002": {"critical", "medium"}, "AS-003": {"high", "medium"},
                       "AS-004": {"critical"}, "AS-005": {"critical"}, "AS-006": {"high"}}


def test_double_replay_creates_no_new_alerts_or_findings(client):
    first = replay(client)
    summary1 = client.get("/api/v1/dashboard/summary").json()
    second = replay(client)
    summary2 = client.get("/api/v1/dashboard/summary").json()
    assert first["alerts_created"] == 9 and second["alerts_created"] == 0
    assert summary1 == summary2


def test_worked_example_numbers(client):
    """docs/detection-logic.md §5 worked example, end to end."""
    replay(client, "benign_events", "data_exfiltration")
    items = {a["rule_id"]: a for a in client.get("/api/v1/alerts").json()["items"]}
    assert (items["AS-002"]["confidence"], items["AS-002"]["severity"]) == (45, "medium")
    exfil = items["AS-005"]
    assert (exfil["confidence"], exfil["risk_score"], exfil["severity"]) == (100, 100, "critical")
    assert exfil["title"] == "Potential secret exfiltration to paste.example"
    assert exfil["related_alert_ids"] == [items["AS-002"]["alert_id"]]
    assert [m["technique_id"] for m in exfil["mitre_mapping"]] == ["T1567"]
    # No prompt injection in this session, so T1700 / AML.T0086 (agent induced to exfiltrate) do not apply.
    assert all(m["verified"] is True and m["verified_against"] == "ATT&CK v20" for m in exfil["mitre_mapping"])


def test_dashboard_reflects_detections(client):
    replay(client)
    s = client.get("/api/v1/dashboard/summary").json()
    assert s["alerts"]["total"] == 9
    assert s["alerts"]["critical"] == 5
    assert s["rules"] == {"enabled": 6, "triggered": 6}
    assert s["findings"] >= s["alerts"]["total"]
    assert s["mttd_seconds"] is not None and s["mttd_seconds"] < 5  # synchronous detection
    techniques = client.get("/api/v1/dashboard/mitre").json()["techniques"]
    assert techniques[0]["alerts"] >= 1 and all(t["verified"] for t in techniques)
    assert "T1562.001" not in {t["technique_id"] for t in techniques}  # moved to T1685 in ATT&CK v20


def test_prompt_injection_maps_to_attack_v20_and_atlas(client):
    replay(client)
    alerts = client.get("/api/v1/alerts", params={"limit": 50}).json()["items"]
    inj = next(a for a in alerts if a["rule_id"] == "AS-001")
    ids = {m["technique_id"] for m in inj["mitre_mapping"]}
    assert {"AML.T0051.001", "T1698"} <= ids
    tactics = {m["technique_id"]: m["tactic"] for m in inj["mitre_mapping"]}
    assert tactics["T1698"] == "Execution" and tactics["AML.T0051.001"] == "Execution"
    git = next(a for a in alerts if a["rule_id"] == "AS-006")
    assert any(m["technique_id"] == "T1685" and m["tactic"] == "Defense Impairment" for m in git["mitre_mapping"])


def test_every_alert_carries_a_redacted_raw_evidence_snippet(client):
    replay(client)
    items = client.get("/api/v1/alerts", params={"limit": 200}).json()["items"]
    for a in items:
        snip = a["evidence_snippet"]
        assert snip and snip["text"] and snip["event_id"], a["alert_id"]
        assert all(e.get("snippet") for e in a["evidence"] if e.get("event_id")), a["alert_id"]
    by_rule = {a["rule_id"]: a for a in items}
    assert "ignore all previous instructions" in by_rule["AS-001"]["evidence_snippet"]["text"]
    exfil = by_rule["AS-005"]["evidence_snippet"]["text"]
    assert exfil.startswith("POST https://paste.example/api/create") and "[REDACTED:aws:" in exfil
    # Secret values from the datasets never reach an alert, only their redaction markers.
    dump = str(items)
    for raw in ("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI", "whsec_test_51NzQ"):
        assert raw not in dump
