"""Sample datasets must stay valid against the event schema (docs/event-schema.md)."""

import json
from pathlib import Path

import pytest

from app.models import EventType

SAMPLE_DIR = Path(__file__).resolve().parents[3] / "sample-data"
EXPECTED_FILES = {
    "benign_events",
    "prompt_injection",
    "secret_exposure",
    "dependency_confusion",
    "suspicious_shell",
    "data_exfiltration",
    "malicious_git_activity",
}
REQUIRED = {"event_id", "timestamp", "agent", "user", "repository", "event_type",
            "action", "resource", "context", "result"}
AGENT_NAMES = {"cursor", "copilot", "claude-code", "internal-llm", "other"}
RESOURCE_TYPES = {"file", "command", "package", "url", "host", "prompt", "git_ref"}
SOURCES = {"ide", "cli", "ci", "api"}
RESULTS = {"success", "failure", "blocked"}


def _load(name: str) -> list[dict]:
    lines = (SAMPLE_DIR / f"{name}.ndjson").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def test_all_datasets_present():
    assert {p.stem for p in SAMPLE_DIR.glob("*.ndjson")} == EXPECTED_FILES


@pytest.mark.parametrize("name", sorted(EXPECTED_FILES))
def test_events_match_schema(name):
    events = _load(name)
    assert events, f"{name} is empty"
    for e in events:
        assert REQUIRED <= e.keys(), e["event_id"]
        assert e["event_type"] in set(EventType)
        assert e["agent"]["name"] in AGENT_NAMES
        assert e["resource"]["type"] in RESOURCE_TYPES
        assert e["context"]["source"] in SOURCES
        assert e["context"]["session_id"]
        assert e["result"] in RESULTS
        assert e["timestamp"].endswith("Z")


def test_event_ids_unique_across_datasets():
    ids = [e["event_id"] for name in EXPECTED_FILES for e in _load(name)]
    assert len(ids) == len(set(ids))


def test_parent_event_ids_resolve_within_dataset():
    for name in EXPECTED_FILES:
        events = _load(name)
        ids = {e["event_id"] for e in events}
        for e in events:
            parent = e["context"].get("parent_event_id")
            assert parent is None or parent in ids, (name, e["event_id"])
