from datetime import datetime, timedelta, timezone

import pytest

from tests.conftest import AUTH, make_event


@pytest.fixture()
def seeded(client):
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
    events = []
    for i in range(5):
        events.append(
            make_event(
                event_id=f"q{i}",
                timestamp=(base + timedelta(minutes=i)).isoformat(),
                context={"session_id": "s-a" if i < 3 else "s-b", "source": "ide"},
                event_type="file_read" if i % 2 == 0 else "shell_execution",
                resource={"type": "file", "path": f"src/mod{i}.py"} if i % 2 == 0
                else {"type": "command", "path": f"npm run task{i}"},
            )
        )
    resp = client.post("/api/v1/events/bulk", json=events, headers=AUTH)
    assert resp.json()["accepted"] == 5
    return client


def ids(resp):
    return [e["event_id"] for e in resp.json()["items"]]


def test_newest_first_with_cursor_pagination(seeded):
    page1 = seeded.get("/api/v1/events", params={"limit": 2})
    assert ids(page1) == ["q4", "q3"]
    page2 = seeded.get("/api/v1/events", params={"limit": 2, "cursor": page1.json()["next_cursor"]})
    assert ids(page2) == ["q2", "q1"]
    page3 = seeded.get("/api/v1/events", params={"limit": 2, "cursor": page2.json()["next_cursor"]})
    assert ids(page3) == ["q0"]
    assert page3.json()["next_cursor"] is None


def test_filters_combine(seeded):
    assert ids(seeded.get("/api/v1/events", params={"session_id": "s-a"})) == ["q2", "q1", "q0"]
    resp = seeded.get("/api/v1/events", params=[("event_type", "shell_execution"), ("session_id", "s-a")])
    assert ids(resp) == ["q1"]
    assert ids(seeded.get("/api/v1/events", params={"q": "task3"})) == ["q3"]
    assert ids(seeded.get("/api/v1/events", params={"has_alert": "true"})) == []


def test_like_wildcards_in_q_are_literal(seeded):
    assert ids(seeded.get("/api/v1/events", params={"q": "%"})) == []


def test_bad_cursor_is_400(seeded):
    assert seeded.get("/api/v1/events", params={"cursor": "garbage"}).status_code == 400


def test_get_event_detail_and_404(seeded):
    detail = seeded.get("/api/v1/events/q0").json()
    assert detail["raw_event"]["event_id"] == "q0"
    assert detail["ingest_hash"]
    assert seeded.get("/api/v1/events/nope").status_code == 404


def test_summary_counts_ingested_events(seeded):
    body = seeded.get("/api/v1/dashboard/summary").json()
    assert body["events_ingested"] == 5
    assert body["agents"]["monitored"] == 1
    assert body["repositories"] == 1
