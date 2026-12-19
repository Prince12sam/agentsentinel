"""Schema validation with field-level, human-readable errors."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from pydantic import ValidationError

from app.schemas.event import RawEvent


class EventValidationError(Exception):
    def __init__(self, errors: list[dict[str, Any]]):
        self.errors = errors
        super().__init__(self.message)

    @property
    def message(self) -> str:
        return "; ".join(f"{e['loc']}: {e['message']}" if e["loc"] else e["message"] for e in self.errors)


def _loc(parts: tuple) -> str:
    return ".".join(str(p) for p in parts)


def validate(payload: Any, *, now: datetime, max_future_skew_seconds: int) -> RawEvent:
    if not isinstance(payload, dict):
        raise EventValidationError([{"loc": "", "message": "event must be a JSON object"}])
    try:
        event = RawEvent.model_validate(payload)
    except ValidationError as exc:
        raise EventValidationError(
            [{"loc": _loc(e["loc"]), "message": e["msg"]} for e in exc.errors()]
        ) from None
    if event.timestamp - now > timedelta(seconds=max_future_skew_seconds):
        raise EventValidationError(
            [{"loc": "timestamp", "message": "timestamp is more than 5 minutes in the future"}]
        )
    return event
