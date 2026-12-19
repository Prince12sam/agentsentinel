"""Rule interface and the value types the engine passes around (docs/detection-logic.md §3)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, ClassVar, Protocol

if TYPE_CHECKING:
    from app.detection.context import SessionContext


@dataclass(frozen=True)
class Signal:
    """One piece of evidence. Negative weights are mitigations."""

    name: str
    weight: int
    description: str
    event_id: str
    mitre: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "signal": self.name,
            "weight": self.weight,
            "summary": self.description,
            "event_id": self.event_id,
            "mitre": list(self.mitre),
        }


@dataclass
class RuleResult:
    signals: list[Signal]
    #: Part of the dedup key: rule_id | session_id | primary_resource.
    primary_resource: str
    #: A sequence signal can raise the base severity (e.g. AS-001 → critical).
    escalate_to: str | None = None
    #: Negative to lower severity (e.g. -1 when the agent's own guard blocked the action).
    severity_shift: int = 0
    title: str | None = None

    @property
    def net_weight(self) -> int:
        return sum(s.weight for s in self.signals)


class EventView:
    """Read-only helper over a normalized event dict."""

    def __init__(self, data: dict[str, Any], timestamp: datetime):
        self.data = data
        self.timestamp = timestamp

    @property
    def id(self) -> str:
        return self.data["event_id"]

    @property
    def type(self) -> str:
        return self.data["event_type"]

    @property
    def session_id(self) -> str:
        return self.data["context"]["session_id"]

    @property
    def repository(self) -> str:
        return self.data["repository"]

    @property
    def details(self) -> dict[str, Any]:
        return self.data.get("details") or {}

    @property
    def resource_type(self) -> str:
        return self.data["resource"]["type"]

    @property
    def resource_path(self) -> str | None:
        return self.data["resource"].get("path")

    @property
    def result(self) -> str:
        return self.data.get("result", "success")

    @property
    def instruction_source(self) -> str | None:
        return self.data["context"].get("instruction_source")

    @property
    def enrichment(self) -> dict[str, Any]:
        return self.data.get("enrichment") or {}

    @property
    def sensitivity(self) -> str:
        return self.enrichment.get("sensitivity", "low")

    @property
    def destination_host(self) -> str | None:
        return self.enrichment.get("destination_host")

    @property
    def fingerprints(self) -> list[str]:
        return list(self.details.get("secret_fingerprints") or [])

    def text(self, *fields: str) -> str:
        """Concatenate string detail fields (all known text fields when none are given)."""
        names = fields or ("text", "content_excerpt", "diff_excerpt", "body_excerpt", "command")
        return "\n".join(v for k in names if isinstance(v := self.details.get(k), str))


class DetectionRule(Protocol):
    rule_id: ClassVar[str]
    name: ClassVar[str]
    category: ClassVar[str]
    default_severity: ClassVar[str]
    event_types: ClassVar[frozenset[str]]
    mitre: ClassVar[tuple[str, ...]]
    version: ClassVar[int]
    recommended_action: ClassVar[str]

    def evaluate(self, event: EventView, ctx: "SessionContext") -> RuleResult | None: ...


@dataclass
class RuleMeta:
    """Static description used to seed the rules table."""

    rule_id: str
    name: str
    category: str
    severity: str
    version: int
    mitre: list[str] = field(default_factory=list)
