"""Inbound event schema (docs/event-schema.md §1). This is AgentSentinel's own format;
source adapters translate vendor telemetry into it."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from app.models.enums import EventType, Sensitivity


class AgentName(StrEnum):
    CURSOR = "cursor"
    COPILOT = "copilot"
    CLAUDE_CODE = "claude-code"
    INTERNAL_LLM = "internal-llm"
    OTHER = "other"


class ResourceType(StrEnum):
    FILE = "file"
    COMMAND = "command"
    PACKAGE = "package"
    URL = "url"
    HOST = "host"
    PROMPT = "prompt"
    GIT_REF = "git_ref"


class Source(StrEnum):
    IDE = "ide"
    CLI = "cli"
    CI = "ci"
    API = "api"


class InstructionSource(StrEnum):
    DEVELOPER_PROMPT = "developer_prompt"
    REPOSITORY_CONTENT = "repository_content"
    RETRIEVED_CONTEXT = "retrieved_context"
    TOOL_OUTPUT = "tool_output"
    UNKNOWN = "unknown"


class Result(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    BLOCKED = "blocked"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class AgentRef(_Strict):
    id: str = Field(min_length=1, max_length=64)
    name: AgentName
    version: str | None = Field(default=None, max_length=32)


class ResourceRef(_Strict):
    type: ResourceType
    path: str | None = Field(default=None, max_length=4096)


class EventContext(_Strict):
    session_id: str = Field(min_length=1, max_length=64)
    source: Source
    parent_event_id: str | None = Field(default=None, max_length=64)
    instruction_source: InstructionSource | None = None


class EventMetadata(BaseModel):
    model_config = ConfigDict(extra="allow")
    sensitivity: Sensitivity | None = None


class RawEvent(_Strict):
    """Client-supplied event. Platform fields (received_at, ingest_hash, enrichment, redactions)
    are rejected because extra keys are forbidden."""

    event_id: str | None = Field(default=None, min_length=1, max_length=64)
    timestamp: AwareDatetime
    agent: AgentRef
    user: str = Field(min_length=1, max_length=64)
    repository: str = Field(min_length=1, max_length=128)
    event_type: EventType
    action: str = Field(min_length=1, max_length=64)
    resource: ResourceRef
    context: EventContext
    details: dict[str, Any] = Field(default_factory=dict)
    result: Result
    metadata: EventMetadata = Field(default_factory=EventMetadata)


# ----------------------------------------------------------------------------- responses


class IngestFinding(BaseModel):
    finding_id: str
    rule_id: str
    confidence: int


class IngestAlert(BaseModel):
    alert_id: str
    action: str
    severity: str


class IngestResponse(BaseModel):
    event_id: str
    duplicate: bool
    findings: list[IngestFinding] = []
    alerts: list[IngestAlert] = []


class LineError(BaseModel):
    line: int
    message: str


class BulkResponse(BaseModel):
    accepted: int
    duplicates: int
    rejected: int
    errors: list[LineError]
    alerts_created: int


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    timestamp: datetime
    received_at: datetime
    agent_id: str
    user_id: str | None
    session_id: str | None
    repository: str | None
    event_type: str
    action: str | None
    resource_type: str | None
    resource_path: str | None
    result: str | None
    sensitivity: str | None
    normalized: dict[str, Any]


class EventDetail(EventOut):
    raw_event: dict[str, Any]
    ingest_hash: str


class EventPage(BaseModel):
    items: list[EventOut]
    next_cursor: str | None
