from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, utcnow


class Event(Base):
    """A normalized, redacted telemetry event (see docs/event-schema.md)."""

    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_session_ts", "session_id", "timestamp"),
        Index("ix_events_agent_ts", "agent_id", "timestamp"),
        Index("ix_events_type_ts", "event_type", "timestamp"),
        Index("ix_events_repository", "repository"),
    )

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.agent_id"))
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.user_id"))
    session_id: Mapped[str | None] = mapped_column(String(64))
    repository: Mapped[str | None] = mapped_column(String(128))
    event_type: Mapped[str] = mapped_column(String(32))
    action: Mapped[str | None] = mapped_column(String(64))
    resource_type: Mapped[str | None] = mapped_column(String(32))
    resource_path: Mapped[str | None] = mapped_column(String(1024))
    result: Mapped[str | None] = mapped_column(String(32))
    sensitivity: Mapped[str | None] = mapped_column(String(16))
    normalized: Mapped[dict] = mapped_column(JSON, default=dict)
    raw_event: Mapped[dict] = mapped_column(JSON, default=dict)
    ingest_hash: Mapped[str] = mapped_column(String(64), unique=True)
