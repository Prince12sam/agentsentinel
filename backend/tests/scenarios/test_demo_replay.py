"""Milestone 2 exit criteria: all sample files ingest; invalid lines are reported; replay is idempotent."""

import json
from pathlib import Path

from sqlalchemy import func, select, text

from app.models import Event
from tests.conftest import AUTH

SAMPLE_DIR = Path(__file__).resolve().parents[3] / "sample-data"
FAKE_SECRETS = ["AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "whsec_test_51NzQEXAMPLEEXAMPLE"]


def line_counts() -> dict[str, int]:
    return {
        p.stem: sum(1 for line in p.read_text(encoding="utf-8").splitlines() if line.strip())
        for p in SAMPLE_DIR.glob("*.ndjson")
    }


def test_replay_requires_api_key(client):
    assert client.post("/api/v1/demo/replay").status_code == 401


def test_every_sample_file_ingests_completely(client):
    resp = client.post("/api/v1/demo/replay", headers=AUTH)
    assert resp.status_code == 202
    body = resp.json()
    counts = line_counts()
    assert {d["dataset"]: d["accepted"] for d in body["datasets"]} == counts
    assert body["rejected"] == 0 and body["duplicates"] == 0
    assert body["simulated"] is True

    from app.database import session_scope

    with session_scope() as s:
        assert s.scalar(select(func.count()).select_from(Event)) == sum(counts.values())


def test_replay_is_idempotent(client):
    first = client.post("/api/v1/demo/replay", headers=AUTH).json()
    second = client.post("/api/v1/demo/replay", headers=AUTH).json()
    assert second["accepted"] == 0
    assert second["duplicates"] == first["accepted"]


def test_rebase_keeps_events_in_the_default_window(client):
    client.post("/api/v1/demo/replay", headers=AUTH)
    total = sum(line_counts().values())
    resp = client.get("/api/v1/events", params={"limit": 200})
    assert len(resp.json()["items"]) == total
    assert client.get("/api/v1/dashboard/summary").json()["events_ingested"] == total


def test_no_sample_secret_is_stored_anywhere(client):
    client.post("/api/v1/demo/replay", headers=AUTH)
    from app.database import session_scope

    with session_scope() as s:
        dump = json.dumps(
            [list(r) for r in s.execute(text("SELECT normalized, raw_event, resource_path FROM events")).all()]
        )
    for secret in FAKE_SECRETS:
        assert secret not in dump


def test_exfiltration_fingerprints_match_between_env_read_and_upload(client):
    """The property AS-005 relies on in milestone 3."""
    client.post("/api/v1/demo/replay", json={"datasets": ["data_exfiltration"]}, headers=AUTH)
    env_read = client.get("/api/v1/events/evt-ex-003").json()
    upload = client.get("/api/v1/events/evt-ex-006").json()
    env_fps = set(env_read["normalized"]["details"]["secret_fingerprints"])
    up_fps = set(upload["normalized"]["details"]["secret_fingerprints"])
    assert env_fps & up_fps
    assert upload["normalized"]["enrichment"]["destination_allowlisted"] is False


def test_invalid_lines_are_reported_per_dataset(client, settings_env, monkeypatch):
    from app.config import get_settings

    bad_dir = settings_env / "bad-samples"
    bad_dir.mkdir()
    good = (SAMPLE_DIR / "benign_events.ndjson").read_text(encoding="utf-8").splitlines()
    bad = good[:2] + ['{"event_id": "x", "event_type": "file_read"}', "not json"] + good[2:3]
    (bad_dir / "mixed.ndjson").write_text("\n".join(bad), encoding="utf-8")
    monkeypatch.setattr(get_settings(), "sample_data_dir", bad_dir)

    body = client.post("/api/v1/demo/replay", headers=AUTH).json()
    ds = body["datasets"][0]
    assert ds["accepted"] == 3
    assert [e["line"] for e in ds["errors"]] == [3, 4]


def test_unknown_dataset_is_422(client):
    resp = client.post("/api/v1/demo/replay", json={"datasets": ["nope"]}, headers=AUTH)
    assert resp.status_code == 422


def test_reset_clears_events_and_is_blocked_in_production(client, monkeypatch):
    client.post("/api/v1/demo/replay", headers=AUTH)
    resp = client.post("/api/v1/demo/replay", json={"reset": True, "datasets": ["benign_events"]}, headers=AUTH)
    assert resp.json()["accepted"] == line_counts()["benign_events"]

    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "env", "production")
    assert client.post("/api/v1/demo/replay", json={"reset": True}, headers=AUTH).status_code == 403
    assert client.get("/api/v1/health").json()["demo_mode"] is False
