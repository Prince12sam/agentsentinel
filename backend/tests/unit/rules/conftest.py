"""Builders for rule unit tests: normalized events and an in-memory session context."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.detection import policy
from app.detection.base import EventView
from app.detection.context import PriorFinding, SessionContext
from app.ingestion.normalizer import classify_path

T0 = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)


def ev(event_type: str, *, id: str = "e1", path: str | None = None, rtype: str | None = None,
       details: dict | None = None, session: str = "s1", repo: str = "payments-api",
       instruction: str = "developer_prompt", result: str = "success", sensitivity: str | None = None,
       dest: str | None = None, allowlisted: bool | None = None, metadata: dict | None = None,
       offset: int = 0) -> EventView:
    rtype = rtype or {"shell_execution": "command", "dependency_operation": "package", "api_request": "url",
                      "network_connection": "host", "git_operation": "git_ref",
                      "prompt_submitted": "prompt"}.get(event_type, "file")
    if sensitivity is None:
        sensitivity = classify_path(path) if rtype == "file" else "low"
        if (details or {}).get("secret_fingerprints"):
            sensitivity = "high"
    if dest is not None and allowlisted is None:
        allowlisted = policy.is_egress_allowlisted(dest)
    data = {
        "event_id": id,
        "event_type": event_type,
        "agent": {"id": "agent-001", "name": "cursor"},
        "user": "dev",
        "repository": repo,
        "action": "x",
        "resource": {"type": rtype, "path": path},
        "context": {"session_id": session, "source": "ide", "instruction_source": instruction},
        "details": details or {},
        "result": result,
        "metadata": metadata or {},
        "enrichment": {
            "repo_criticality": policy.repo_criticality(repo),
            "sensitivity": sensitivity,
            "destination_host": dest,
            "destination_allowlisted": allowlisted,
        },
    }
    return EventView(data, T0 + timedelta(seconds=offset))


class FakeContext(SessionContext):
    """Real SessionContext logic over in-memory prior events/findings (no database)."""

    def __init__(self, prior: list[EventView] | None = None, findings: list[PriorFinding] | None = None,
                 seen_hosts: set[str] | None = None):
        self.__dict__["prior_events"] = prior or []
        self.__dict__["prior_findings"] = findings or []
        self._seen = seen_hosts or set()

    def destination_seen_before(self, host: str) -> bool:
        return host in self._seen


def finding(rule_id: str, event_id: str = "p1", resource: str = "README.md", confidence: float = 85,
            signals: tuple[str, ...] = ("instruction_override",)) -> PriorFinding:
    return PriorFinding(f"F-{event_id}", rule_id, event_id, resource, confidence, signals)


@pytest.fixture()
def ctx():
    return FakeContext()


def names(result) -> set[str]:
    return {s.name for s in result.signals} if result else set()


def net(result) -> int:
    return result.net_weight if result else 0
