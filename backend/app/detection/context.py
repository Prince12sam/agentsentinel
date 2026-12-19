"""Session context: a read-only view of the correlation window for one event.

Built from the database for each event rather than an in-memory LRU, so it survives restarts and
stays deterministic: the window is defined by *event* timestamps, never the wall clock.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import cached_property
from statistics import median

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.base import EventView
from app.models import Event, Finding


def _naive(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


@dataclass
class PriorFinding:
    finding_id: str
    rule_id: str
    event_id: str
    primary_resource: str | None
    confidence: float
    signal_names: tuple[str, ...]


class SessionContext:
    def __init__(self, db: Session, event: EventView, window_seconds: int):
        self.db = db
        self.event = event
        self.window = timedelta(seconds=window_seconds)
        self.start = _naive(event.timestamp) - self.window
        self.end = _naive(event.timestamp)

    @cached_property
    def prior_events(self) -> list[EventView]:
        """Same session, inside the window, at or before this event (excluding it)."""
        rows = self.db.execute(
            select(Event.normalized, Event.timestamp)
            .where(
                Event.session_id == self.event.session_id,
                Event.timestamp >= self.start,
                Event.timestamp <= self.end,
                Event.event_id != self.event.id,
            )
            .order_by(Event.timestamp, Event.event_id)
        ).all()
        return [EventView(n, ts) for n, ts in rows]

    @cached_property
    def prior_findings(self) -> list[PriorFinding]:
        ids = [e.id for e in self.prior_events]
        if not ids:
            return []
        rows = self.db.scalars(
            select(Finding).where(Finding.event_id.in_(ids)).order_by(Finding.created_at, Finding.finding_id)
        ).all()
        return [
            PriorFinding(
                f.finding_id, f.rule_id, f.event_id, f.primary_resource, f.confidence,
                tuple(s["signal"] for s in f.signals or []),
            )
            for f in rows
        ]

    @cached_property
    def fingerprints_seen(self) -> dict[str, str]:
        """fingerprint → first event id in the window that carried it."""
        seen: dict[str, str] = {}
        for e in self.prior_events:
            for fp in e.fingerprints:
                seen.setdefault(fp, e.id)
        return seen

    def findings_for(self, rule_id: str) -> list[PriorFinding]:
        return [f for f in self.prior_findings if f.rule_id == rule_id]

    def high_sensitivity_reads(self) -> list[EventView]:
        return [e for e in self.prior_events if e.type == "file_read" and e.sensitivity == "high"]

    def session_median_bytes_out(self) -> float | None:
        values = [
            e.details["bytes_out"] for e in self.prior_events
            if isinstance(e.details.get("bytes_out"), (int, float)) and e.details["bytes_out"] > 0
        ]
        return median(values) if values else None

    def destination_seen_before(self, host: str) -> bool:
        """Has any session in the environment contacted this host before this event?"""
        expr = Event.normalized["enrichment"]["destination_host"].as_string()
        return (
            self.db.scalar(
                select(Event.event_id)
                .where(expr == host, Event.timestamp < self.end, Event.event_id != self.event.id)
                .limit(1)
            )
            is not None
        )
