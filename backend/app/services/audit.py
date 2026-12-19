"""Append-only, hash-chained audit trail (docs/alerting-and-response.md §6).

hash = sha256(prev_hash ‖ canonical_json(record)). Changing or deleting any row breaks every later
hash, which `verify_chain` detects. Callers add the row to the session; it is committed with the change
it describes, so an audited action and its audit entry succeed or fail together.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditLog

SYSTEM = "system"


def _canonical(row: AuditLog) -> str:
    ts = row.timestamp.replace(tzinfo=None) if row.timestamp.tzinfo else row.timestamp
    return json.dumps(
        {
            "audit_id": row.audit_id,
            "timestamp": ts.isoformat(timespec="microseconds"),
            "actor": row.actor,
            "actor_type": row.actor_type,
            "action": row.action,
            "target_type": row.target_type,
            "target_id": row.target_id,
            "details": row.details,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _digest(prev_hash: str | None, row: AuditLog) -> str:
    return hashlib.sha256(((prev_hash or "") + _canonical(row)).encode()).hexdigest()


def _uuid7() -> str:
    ms = time.time_ns() // 1_000_000
    rand = int.from_bytes(os.urandom(10), "big")
    value = ((ms & ((1 << 48) - 1)) << 80) | (0x7 << 76) | ((rand >> 62 & 0xFFF) << 64) | (0b10 << 62)
    return str(uuid.UUID(int=value | (rand & ((1 << 62) - 1))))


def _next_id(prev_id: str | None) -> str:
    """Strictly increasing IDs, so ordering by audit_id is chain order even within one millisecond."""
    new = _uuid7()
    if prev_id:
        prev = prev_id.removeprefix("AUD-")
        if new <= prev:
            new = str(uuid.UUID(int=uuid.UUID(prev).int + 1))
    return f"AUD-{new}"


def _last(db: Session) -> AuditLog | None:
    # Pending rows in this session count too, so two records in one transaction chain correctly.
    pending = [o for o in db.new if isinstance(o, AuditLog)]
    if pending:
        return max(pending, key=lambda r: r.audit_id)
    return db.scalar(select(AuditLog).order_by(AuditLog.audit_id.desc()).limit(1))


def record(
    db: Session,
    *,
    action: str,
    target_type: str,
    target_id: str | None,
    actor: str = SYSTEM,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    actor_type = "system" if actor == SYSTEM else actor.split(":", 1)[0]
    prev = _last(db)
    row = AuditLog(
        audit_id=_next_id(prev.audit_id if prev else None),
        timestamp=datetime.now(timezone.utc),
        actor=actor,
        actor_type=actor_type,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details or {},
        prev_hash=prev.hash if prev else None,
    )
    row.hash = _digest(row.prev_hash, row)
    db.add(row)
    return row


def verify_chain(db: Session) -> tuple[bool, str | None]:
    """Returns (ok, first_bad_audit_id)."""
    prev_hash: str | None = None
    for row in db.scalars(select(AuditLog).order_by(AuditLog.audit_id)):
        if row.prev_hash != prev_hash or row.hash != _digest(prev_hash, row):
            return False, row.audit_id
        prev_hash = row.hash
    return True, None
