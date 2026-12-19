"""Orchestrates one event through validate → normalize → redact → enrich → store.

Detection (milestone 3) plugs in after the store step; until then findings and alerts are empty.
"""

from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.detection import policy
from app.detection.engine import DetectionEngine
from app.ingestion import normalizer, validator
from app.ingestion.redaction import Redactor
from app.models import Agent, Event, User

VENDORS = {
    "cursor": "Cursor",
    "copilot": "GitHub Copilot",
    "claude-code": "Claude Code",
    "internal-llm": "Internal LLM agent",
    "other": "Other",
}


def uuid7() -> str:
    """RFC 9562 UUIDv7 (time-ordered). Python 3.12 has no uuid.uuid7."""
    ms = time.time_ns() // 1_000_000
    rand = int.from_bytes(os.urandom(10), "big")
    value = (ms & ((1 << 48) - 1)) << 80
    value |= 0x7 << 76
    value |= (rand >> 62 & 0xFFF) << 64
    value |= 0b10 << 62
    value |= rand & ((1 << 62) - 1)
    return str(uuid.UUID(int=value))


@dataclass
class IngestOutcome:
    event_id: str
    duplicate: bool
    findings: list[dict[str, Any]] = field(default_factory=list)
    alerts: list[dict[str, Any]] = field(default_factory=list)


class IngestPipeline:
    def __init__(
        self,
        db: Session,
        *,
        salt: str,
        max_future_skew_seconds: int = 300,
        engine: DetectionEngine | None = None,
    ):
        self.db = db
        self.redactor = Redactor(salt)
        self.max_future_skew_seconds = max_future_skew_seconds
        self.engine = engine

    # ------------------------------------------------------------------ public

    def ingest(self, payload: Any, *, now: datetime | None = None) -> IngestOutcome:
        """Validate and store one event. Raises EventValidationError. Does not commit."""
        now = now or datetime.now(timezone.utc)
        raw = validator.validate(payload, now=now, max_future_skew_seconds=self.max_future_skew_seconds)
        event_id = raw.event_id or f"evt-{uuid7()}"
        ts = raw.timestamp.astimezone(timezone.utc)
        hash_ = normalizer.ingest_hash(raw.agent.id, event_id, ts.isoformat(), raw.event_type.value)

        if self._exists(event_id, hash_):
            return IngestOutcome(event_id=event_id, duplicate=True)

        data = normalizer.normalize(raw, event_id)

        # Redact the normalized event and the stored raw copy. Nothing un-redacted reaches the DB.
        red = self.redactor.redact(data)
        data = red.value
        raw_copy = self.redactor.redact(payload).value
        if red.fingerprints:
            existing = data["details"].get("secret_fingerprints") or []
            data["details"]["secret_fingerprints"] = sorted(set(existing) | set(red.fingerprints))
        data["redactions"] = [r.as_dict() for r in red.redactions]

        agent_first_seen = self._upsert_agent(raw, ts)
        self._upsert_user(raw.user)

        sensitivity = self._sensitivity(raw, data, bool(red.redactions))
        host = normalizer.destination_host(data)
        data["enrichment"] = {
            "repo_criticality": policy.repo_criticality(raw.repository),
            "agent_first_seen": agent_first_seen,
            "destination_host": host,
            "destination_allowlisted": policy.is_egress_allowlisted(host),
            "sensitivity": sensitivity,
        }
        data["received_at"] = now.isoformat()

        row = Event(
                event_id=event_id,
                timestamp=ts,
                received_at=now,
                agent_id=raw.agent.id,
                user_id=raw.user,
                session_id=raw.context.session_id,
                repository=raw.repository,
                event_type=raw.event_type.value,
                action=raw.action,
                resource_type=raw.resource.type.value,
                resource_path=data["resource"]["path"],
                result=raw.result.value,
                sensitivity=sensitivity,
                normalized=data,
                raw_event=raw_copy,
                ingest_hash=hash_,
        )
        self.db.add(row)
        self.db.flush()
        findings, alerts = self.engine.process(row) if self.engine else ([], [])
        return IngestOutcome(event_id=event_id, duplicate=False, findings=findings, alerts=alerts)

    def ingest_many(self, items: list[tuple[int, Any]]) -> "BatchOutcome":
        """Ingest a batch; one bad line never rejects the others. Commits once at the end."""
        out = BatchOutcome()
        now = datetime.now(timezone.utc)
        for line, payload in items:
            try:
                with self.db.begin_nested():
                    result = self.ingest(payload, now=now)
            except validator.EventValidationError as exc:
                out.errors.append({"line": line, "message": exc.message})
                continue
            except IntegrityError:
                # Lost a race with a concurrent insert of the same event.
                out.duplicates += 1
                continue
            if result.duplicate:
                out.duplicates += 1
            else:
                out.accepted += 1
                out.alerts_created += sum(1 for a in result.alerts if a.get("action") == "created")
        self.db.commit()
        return out

    # ------------------------------------------------------------------ helpers

    def _exists(self, event_id: str, hash_: str) -> bool:
        if self.db.get(Event, event_id) is not None:
            return True
        return self.db.scalar(select(Event.event_id).where(Event.ingest_hash == hash_)) is not None

    def _upsert_agent(self, raw, ts: datetime) -> bool:
        agent = self.db.get(Agent, raw.agent.id)
        if agent is None:
            self.db.add(
                Agent(
                    agent_id=raw.agent.id,
                    name=raw.agent.name.value,
                    vendor=VENDORS[raw.agent.name.value],
                    version=raw.agent.version,
                    first_seen=ts,
                    last_seen=ts,
                )
            )
            self.db.flush()
            return True
        # SQLite returns naive datetimes; values are always UTC.
        first = agent.first_seen.replace(tzinfo=timezone.utc) if agent.first_seen.tzinfo is None else agent.first_seen
        last = agent.last_seen.replace(tzinfo=timezone.utc) if agent.last_seen.tzinfo is None else agent.last_seen
        agent.first_seen = min(first, ts)
        agent.last_seen = max(last, ts)
        if raw.agent.version:
            agent.version = raw.agent.version
        return False

    def _upsert_user(self, user_id: str) -> None:
        if self.db.get(User, user_id) is None:
            self.db.add(User(user_id=user_id, username=user_id))
            self.db.flush()

    @staticmethod
    def _sensitivity(raw, data: dict[str, Any], has_secrets: bool) -> str:
        if raw.metadata.sensitivity:
            return raw.metadata.sensitivity.value
        if raw.resource.type.value == "file":
            level = normalizer.classify_path(data["resource"]["path"])
            return "high" if has_secrets else level
        return "high" if has_secrets else "low"


@dataclass
class BatchOutcome:
    accepted: int = 0
    duplicates: int = 0
    errors: list[dict[str, Any]] = field(default_factory=list)
    alerts_created: int = 0

    @property
    def rejected(self) -> int:
        return len(self.errors)

    def as_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "duplicates": self.duplicates,
            "rejected": self.rejected,
            "errors": self.errors,
            "alerts_created": self.alerts_created,
        }
