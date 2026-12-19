from datetime import datetime

from sqlalchemy import JSON, DateTime, Float, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, utcnow


class Finding(Base):
    """A rule match on one event. Linked to an alert only once it crosses the threshold."""

    __tablename__ = "findings"

    finding_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    rule_id: Mapped[str] = mapped_column(ForeignKey("rules.rule_id"), index=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("events.event_id"), index=True)
    alert_id: Mapped[str | None] = mapped_column(ForeignKey("alerts.alert_id"), index=True)
    session_id: Mapped[str | None] = mapped_column(String(64))
    primary_resource: Mapped[str | None] = mapped_column(String(1024))
    confidence: Mapped[float] = mapped_column(Float)
    signals: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
