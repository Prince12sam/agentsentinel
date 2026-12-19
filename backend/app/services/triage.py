"""Analyst actions on alerts and rules (docs/alerting-and-response.md §2, docs/api.md PATCH endpoints).

Every change writes an audit entry in the same transaction.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, AlertStatus, Disposition, Rule
from app.services import audit

TRANSITIONS: dict[str, set[str]] = {
    AlertStatus.OPEN: {AlertStatus.INVESTIGATING, AlertStatus.CONTAINED, AlertStatus.RESOLVED},
    AlertStatus.INVESTIGATING: {AlertStatus.CONTAINED, AlertStatus.RESOLVED},
    AlertStatus.CONTAINED: {AlertStatus.RESOLVED},
    AlertStatus.RESOLVED: {AlertStatus.OPEN},
}
# Straight from the queue an alert can only be closed as not-a-threat; a true positive is
# investigated or contained first (docs/soc-operating-model.md §2).
CLOSE_FROM_OPEN = {Disposition.FALSE_POSITIVE, Disposition.BENIGN_TRUE_POSITIVE}


class Conflict(Exception):
    """Invalid transition → 409."""


class Invalid(Exception):
    """Well-formed request that breaks a rule (missing disposition, reason …) → 422."""


def update_alert(
    db: Session,
    alert: Alert,
    *,
    actor: str,
    status: str | None = None,
    disposition: str | None = None,
    assignee: str | None = None,
    assignee_set: bool = False,
    reason: str | None = None,
) -> Alert:
    reason = (reason or "").strip() or None
    if disposition is not None and (status or alert.status) != AlertStatus.RESOLVED:
        raise Invalid("a disposition is only set when resolving")

    if status is not None and status != alert.status:
        before = alert.status
        if status not in TRANSITIONS.get(before, set()):
            raise Conflict(f"cannot move an alert from {before} to {status}")
        if reason is None:
            raise Invalid("a reason is required for every status change")
        if status == AlertStatus.RESOLVED:
            if disposition is None:
                raise Invalid("resolving needs a disposition: true_positive, benign_true_positive or false_positive")
            if before == AlertStatus.OPEN and disposition not in CLOSE_FROM_OPEN:
                raise Conflict("a true positive must be investigated or contained before it is resolved")
            alert.disposition = disposition
            alert.resolved_at = datetime.now(timezone.utc)
        if status == AlertStatus.OPEN:  # reopen
            clash = db.scalar(select(Alert.alert_id).where(
                Alert.dedup_key == alert.dedup_key, Alert.status != AlertStatus.RESOLVED,
                Alert.alert_id != alert.alert_id))
            if clash:
                raise Conflict(f"{clash} is already open for the same rule, session and resource")
            alert.disposition = None
            alert.resolved_at = None
        alert.status = status
        audit.record(db, action="alert.status_changed", target_type="alert", target_id=alert.alert_id,
                     actor=actor, details={"from": before, "to": status, "disposition": alert.disposition,
                                           "reason": reason})
    elif disposition is not None and alert.status == AlertStatus.RESOLVED and disposition != alert.disposition:
        if reason is None:
            raise Invalid("a reason is required to change the disposition")
        audit.record(db, action="alert.disposition_changed", target_type="alert", target_id=alert.alert_id,
                     actor=actor, details={"from": alert.disposition, "to": disposition, "reason": reason})
        alert.disposition = disposition

    if assignee_set and (assignee or None) != alert.assignee:
        audit.record(db, action="alert.assigned", target_type="alert", target_id=alert.alert_id, actor=actor,
                     details={"from": alert.assignee, "to": assignee or None, "reason": reason})
        alert.assignee = assignee or None

    alert.updated_at = datetime.now(timezone.utc)
    db.flush()
    return alert


def toggle_rule(db: Session, rule: Rule, *, enabled: bool, actor: str, reason: str | None) -> Rule:
    reason = (reason or "").strip() or None
    if rule.enabled == enabled:
        return rule
    if reason is None:
        raise Invalid("a reason is required to enable or disable a rule")
    audit.record(db, action="rule.toggled", target_type="rule", target_id=rule.rule_id, actor=actor,
                 details={"enabled": enabled, "reason": reason, "version": rule.version})
    rule.enabled = enabled
    db.flush()
    return rule
