"""Alert and rule API shapes (docs/alerting-and-response.md §1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from typing import Literal

from pydantic import BaseModel, Field

from app.detection.snippet import strongest


class EvidenceSnippet(BaseModel):
    """Verbatim (redacted) excerpt of the event behind the strongest signal."""

    event_id: str | None
    signal: str | None
    text: str


class AlertOut(BaseModel):
    alert_id: str
    rule_id: str
    rule_version: int
    title: str
    threat_category: str
    severity: str
    confidence: int
    risk_score: int
    status: str
    disposition: str | None
    mitre_mapping: list[dict[str, Any]]
    agent_id: str | None
    user_id: str | None
    repository: str | None
    session_id: str | None
    evidence: list[dict[str, Any]]
    evidence_snippet: EvidenceSnippet | None
    related_alert_ids: list[str]
    recommended_action: str | None
    occurrences: int
    assignee: str | None
    first_event_at: datetime | None
    last_event_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_row(cls, a) -> "AlertOut":
        return cls(
            alert_id=a.alert_id, rule_id=a.rule_id, rule_version=a.rule_version or 1, title=a.title,
            threat_category=a.category, severity=a.severity, confidence=a.confidence, risk_score=a.risk_score,
            status=a.status, disposition=a.disposition, mitre_mapping=a.mitre or [], agent_id=a.agent_id,
            user_id=a.user_id, repository=a.repository, session_id=a.session_id, evidence=a.evidence or [],
            evidence_snippet=strongest(a.evidence or []), related_alert_ids=a.related_alert_ids or [], recommended_action=a.recommended_action,
            occurrences=a.occurrences or 1, assignee=a.assignee, first_event_at=a.first_event_at,
            last_event_at=a.last_event_at, created_at=a.created_at, updated_at=a.updated_at,
        )


class AlertPage(BaseModel):
    items: list[AlertOut]
    total: int
    next_cursor: str | None


class TimelineItem(BaseModel):
    event_id: str
    timestamp: datetime
    received_at: datetime | None = None
    event_type: str
    action: str | None
    resource_path: str | None
    summary: str
    is_evidence: bool


class AlertDetail(AlertOut):
    timeline: list[TimelineItem]
    findings: list[dict[str, Any]]
    responses: list[dict[str, Any]]
    audit: list[dict[str, Any]]
    related_alerts: list[dict[str, Any]]


class RuleOut(BaseModel):
    rule_id: str
    name: str
    category: str
    default_severity: str
    enabled: bool
    version: int
    event_types: list[str]
    mitre_mapping: list[dict[str, Any]]
    description: str
    correlation_window_seconds: int
    signals: list[dict[str, Any]]
    findings: int
    alerts: int
    open_alerts: int
    resolved_alerts: int
    false_positives: int
    false_positive_rate: float | None
    last_hit: datetime | None


ACTOR = r"^[A-Za-z0-9._-]{1,40}$"


class AlertPatch(BaseModel):
    status: Literal["open", "investigating", "contained", "resolved"] | None = None
    disposition: Literal["true_positive", "benign_true_positive", "false_positive"] | None = None
    assignee: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9._@ -]{0,64}$")
    reason: str | None = Field(default=None, max_length=500)
    actor: str | None = Field(default=None, pattern=ACTOR, description="Analyst name, recorded as analyst:<actor>")


class RulePatch(BaseModel):
    enabled: bool
    reason: str | None = Field(default=None, max_length=500)
    actor: str | None = Field(default=None, pattern=ACTOR)
