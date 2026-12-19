"""Demo replay of the simulated datasets in sample-data/.

By default timestamps are *rebased*: every selected dataset is shifted by the same offset so its
newest event lands at "now", keeping relative timing (and the dashboard's 30-day window) intact.
Replay is idempotent because duplicates are detected by event_id.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.ingestion.collector import parse_batch
from app.ingestion.pipeline import IngestPipeline
from app.services import audit
from app.models import (
    Agent, Alert, AlertEvent, AuditLog, Event, Finding, Investigation, InvestigationAlert, Response, User,
)


class UnknownDataset(ValueError):
    pass


def available_datasets(sample_dir: Path) -> list[str]:
    return sorted(p.stem for p in sample_dir.glob("*.ndjson")) if sample_dir.is_dir() else []


def reset_database(db: Session) -> None:
    """Remove telemetry and everything derived from it. Rules and settings are kept."""
    for model in (InvestigationAlert, Investigation, AlertEvent, Finding, Response, AuditLog, Alert, Event, Agent,
                  User):
        db.execute(delete(model))
    # The audit chain restarts here; the first entry records why it is empty.
    audit.record(db, action="demo.reset", target_type="system", target_id=None,
                 details={"cleared": "telemetry, findings, alerts, cases, responses, audit"})
    db.commit()


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def select_datasets(sample_dir: Path, datasets: list[str] | None) -> list[str]:
    """The datasets to replay, de-duplicated in request order. Raises UnknownDataset before anything changes."""
    names = available_datasets(sample_dir)
    selected = list(dict.fromkeys(datasets)) if datasets else names
    unknown = sorted(set(selected) - set(names))
    if unknown:
        raise UnknownDataset(f"unknown dataset(s): {', '.join(unknown)}; available: {', '.join(names)}")
    return selected


def replay(
    db: Session,
    pipeline: IngestPipeline,
    sample_dir: Path,
    datasets: list[str] | None,
    *,
    rebase: bool = True,
    max_events: int = 10_000,
) -> dict[str, Any]:
    selected = select_datasets(sample_dir, datasets)

    parsed: dict[str, tuple[list[tuple[int, Any]], list[dict]]] = {}
    for name in selected:
        body = (sample_dir / f"{name}.ndjson").read_bytes()
        parsed[name] = parse_batch(body, "application/x-ndjson", max_events)

    offset = None
    if rebase:
        stamps = [
            ts
            for items, _ in parsed.values()
            for _, ev in items
            if isinstance(ev, dict) and (ts := _parse_ts(ev.get("timestamp"))) is not None
        ]
        if stamps:
            now = datetime.now(timezone.utc).replace(microsecond=0)
            offset = now - max(stamps)
            for items, _ in parsed.values():
                for _, ev in items:
                    ts = _parse_ts(ev.get("timestamp")) if isinstance(ev, dict) else None
                    if ts is not None:
                        ev["timestamp"] = (ts + offset).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    results = []
    totals = {"accepted": 0, "duplicates": 0, "rejected": 0, "alerts_created": 0}
    for name in selected:
        items, parse_errors = parsed[name]
        outcome = pipeline.ingest_many(items)
        outcome.errors = sorted(parse_errors + outcome.errors, key=lambda e: e["line"])
        row = {"dataset": name, **outcome.as_dict()}
        results.append(row)
        for k in totals:
            totals[k] += row[k]

    return {
        "datasets": results,
        **totals,
        "rebased_by_seconds": int(offset.total_seconds()) if offset is not None else None,
        "simulated": True,
    }
