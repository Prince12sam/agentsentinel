"""Response engine (docs/alerting-and-response.md §3–§5).

Runs after the detection engine creates or escalates an alert, and on analyst request.

- Policy: the effective response settings (defaults from response_policy.yaml, overrides from Settings).
- Idempotency: one `responses` row per sha256(alert_id|action|severity). A row that succeeded, was
  skipped or is waiting for approval is never repeated; a failed row is retried only by an analyst,
  and the retry reuses the row. Escalating to a new severity is a new key, so its actions run once.
- Partial failure: each action is recorded on its own; a failed webhook does not stop quarantine.
- Containment: when the policy says set_status: contained and quarantine succeeded, the alert moves to
  `contained` with actor `system`.
- Every attempt writes `response.executed` or `response.failed` to the audit chain.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import Alert, AlertStatus, Response, ResponseAction, ResponseStatus
from app.response import quarantine as quarantine_mod
from app.response.webhook import WebhookClient, is_mock_url
from app.services import audit
from app.services import settings as settings_service
from app.services import triage

DONE = {ResponseStatus.SUCCEEDED, ResponseStatus.SKIPPED, ResponseStatus.PENDING_APPROVAL}


class NotAllowed(Exception):
    """Manual action not permitted by policy → 403/422."""


class NothingToDo(Exception):
    """The action already completed for this alert and severity → 409."""


@dataclass
class Plan:
    actions: list[str]
    set_status: str | None
    matched: str  # "severity:critical" or "override:AS-004"


def idempotency_key(alert_id: str, action: str, severity: str) -> str:
    return hashlib.sha256(f"{alert_id}|{action}|{severity}".encode()).hexdigest()


def plan_for(policy: dict[str, Any], alert: Alert, result: str | None) -> Plan:
    sev = policy["severities"].get(alert.severity) or {"actions": ["audit_log"], "set_status": None}
    for ov in policy.get("overrides", []):
        if ov["rule_id"] == alert.rule_id and (ov.get("when_result") in (None, result)):
            return Plan(list(ov["actions"]), None, f"override:{ov['rule_id']}")
    return Plan(list(sev["actions"]), sev.get("set_status"), f"severity:{alert.severity}")


class ResponseEngine:
    def __init__(self, db: Session, cfg: Settings, *, sleep: Callable[[float], None] | None = None,
                 transport=None):
        self.db = db
        self.cfg = cfg
        self.sleep = sleep
        self.transport = transport

    # ------------------------------------------------------------------ entry points

    def on_alert(self, alert: Alert, *, trigger: str, result: str | None = None) -> list[dict[str, Any]]:
        """Automatic response for a created or escalated alert."""
        policy = settings_service.get(self.db, self.cfg, "response")
        plan = plan_for(policy, alert, result)
        out = []
        quarantined = False
        for action in dict.fromkeys(plan.actions):
            if action == ResponseAction.QUARANTINE_FLAG and policy.get("require_approval_for_quarantine"):
                row, ran = self._propose(alert, plan)
            else:
                row, ran = self._execute(alert, action, actor=audit.SYSTEM, trigger=trigger, plan=plan)
            quarantined |= action == ResponseAction.QUARANTINE_FLAG and row.status == ResponseStatus.SUCCEEDED
            out.append({"action": action, "status": row.status, "executed": ran})
        if plan.set_status == AlertStatus.CONTAINED and quarantined:
            self._contain(alert, plan)
        return out

    def run_manual(self, alert: Alert, action: str, *, actor: str, reason: str) -> Response:
        """Run, retry or approve one action from the investigation view."""
        policy = settings_service.get(self.db, self.cfg, "response")
        if action not in policy.get("manual_allowed", []):
            raise NotAllowed(f"{action} cannot be run by hand (Settings → Response policy → manual actions)")
        existing = self._existing(alert, action)
        if existing is not None and existing.status in (ResponseStatus.SUCCEEDED, ResponseStatus.SKIPPED):
            raise NothingToDo(f"{action} already ran for {alert.alert_id} at {alert.severity} severity")
        approving = existing is not None and existing.status == ResponseStatus.PENDING_APPROVAL
        plan = Plan([action], None, "approval" if approving else "manual")
        row, _ = self._execute(alert, action, actor=actor, trigger="approval" if approving else "manual", plan=plan,
                               reason=reason, force=True)
        # Approving a proposed quarantine completes what the policy would have done automatically.
        if approving and row.status == ResponseStatus.SUCCEEDED:
            sev = policy["severities"].get(alert.severity) or {}
            if sev.get("set_status") == AlertStatus.CONTAINED:
                self._contain(alert, Plan([action], AlertStatus.CONTAINED, f"severity:{alert.severity}, approved"))
        return row

    # ------------------------------------------------------------------ internals

    def _existing(self, alert: Alert, action: str) -> Response | None:
        key = idempotency_key(alert.alert_id, action, alert.severity)
        pending = [o for o in self.db.new if isinstance(o, Response) and o.idempotency_key == key]
        return pending[0] if pending else self.db.scalar(select(Response).where(Response.idempotency_key == key))

    def _new_row(self, alert: Alert, action: str, plan: Plan) -> Response:
        count = self.db.scalar(select(func.count()).select_from(Response)) or 0
        count += sum(1 for o in self.db.new if isinstance(o, Response))
        row = Response(
            response_id=f"RSP-{count + 1:05d}", alert_id=alert.alert_id, action=action,
            status=ResponseStatus.PENDING_APPROVAL, idempotency_key=idempotency_key(alert.alert_id, action,
                                                                                     alert.severity),
            details={"severity": alert.severity, "policy": plan.matched}, attempts=0,
        )
        self.db.add(row)
        return row

    def _propose(self, alert: Alert, plan: Plan) -> tuple[Response, bool]:
        row = self._existing(alert, ResponseAction.QUARANTINE_FLAG)
        if row is not None:
            return row, False
        row = self._new_row(alert, ResponseAction.QUARANTINE_FLAG, plan)
        row.outcome = "Waiting for analyst approval (Settings → Response policy)"
        audit.record(self.db, action="response.proposed", target_type="alert", target_id=alert.alert_id,
                     details={"action": row.action, "response_id": row.response_id, "policy": plan.matched})
        return row, False

    def _execute(self, alert: Alert, action: str, *, actor: str, trigger: str, plan: Plan,
                 reason: str | None = None, force: bool = False) -> tuple[Response, bool]:
        row = self._existing(alert, action)
        if row is not None and (row.status in DONE and not (force and row.status == ResponseStatus.PENDING_APPROVAL)):
            return row, False
        if row is not None and row.status == ResponseStatus.FAILED and not force:
            return row, False  # failures are retried by an analyst, never in a loop
        if row is None:
            row = self._new_row(alert, action, plan)

        ok, outcome, details = self._perform(alert, action, trigger)
        row.attempts = (row.attempts or 0) + int(details.pop("_attempts", 1))
        row.status = ResponseStatus.SUCCEEDED if ok else ResponseStatus.FAILED
        row.outcome = outcome[:512]
        row.details = {**(row.details or {}), **details, "trigger": trigger, "actor": actor}
        row.executed_at = datetime.now(timezone.utc)
        audit.record(self.db, action="response.executed" if ok else "response.failed", target_type="alert",
                     target_id=alert.alert_id, actor=actor,
                     details={"action": action, "response_id": row.response_id, "status": row.status,
                              "outcome": row.outcome, "attempts": row.attempts, "trigger": trigger,
                              "policy": plan.matched, "reason": reason})
        self.db.flush()
        return row, True

    def _perform(self, alert: Alert, action: str, trigger: str) -> tuple[bool, str, dict[str, Any]]:
        if action == ResponseAction.AUDIT_LOG:
            return True, f"Recorded {alert.severity} alert in the audit trail", {}
        if action == ResponseAction.ANALYST_QUEUE:
            return True, "Queued for analyst review", {"queue": "analyst_review"}
        if action == ResponseAction.QUARANTINE_FLAG:
            resource = alert.dedup_key.split("|", 2)[-1]
            res = quarantine_mod.quarantine(self.cfg.quarantine_root, alert_id=alert.alert_id, rule_id=alert.rule_id,
                                            repository=alert.repository, resource=resource,
                                            session_id=alert.session_id)
            return res.ok, res.outcome, res.details
        if action == ResponseAction.SOC_WEBHOOK:
            return self._webhook(alert, trigger)
        return False, f"Unknown action {action}", {"_attempts": 0}

    def _webhook(self, alert: Alert, trigger: str) -> tuple[bool, str, dict[str, Any]]:
        integ = settings_service.get(self.db, self.cfg, "integrations")
        client = WebhookClient(
            url=self.cfg.webhook_url, secret=self.cfg.resolve_webhook_secret(),
            timeout=self.cfg.webhook_timeout_seconds, attempts=self.cfg.webhook_attempts,
            backoff=self.cfg.webhook_backoff_seconds, simulate_failure=integ.get("simulate_webhook_failure", False),
            transport=self.transport, **({"sleep": self.sleep} if self.sleep else {}),
        )
        payload = {
            "type": "alert.escalated" if trigger == "alert.escalated" else "alert.created",
            "alert_id": alert.alert_id, "rule_id": alert.rule_id, "severity": alert.severity,
            "title": alert.title, "repository": alert.repository, "agent_id": alert.agent_id,
            "risk_score": alert.risk_score, "status": alert.status,
            "url": f"{self.cfg.console_url.rstrip('/')}/alerts/{alert.alert_id}",
            "sent_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "simulated": True,
        }
        d = client.send(payload)
        target = "built-in mock" if client.transport is None and is_mock_url(self.cfg.webhook_url) else "webhook"
        details = {"_attempts": d.attempts, "delivery": d.log, "target": target}
        if d.ok:
            return True, f"Delivered to {target} (HTTP {d.status_code}, attempt {d.attempts})", details
        return False, f"Delivery failed after {d.attempts} attempts: {d.error}", details

    def _contain(self, alert: Alert, plan: Plan) -> None:
        if alert.status not in (AlertStatus.OPEN, AlertStatus.INVESTIGATING):
            return
        triage.update_alert(self.db, alert, actor=audit.SYSTEM, status=AlertStatus.CONTAINED,
                            reason=f"Automatic containment: response policy ({plan.matched}), quarantine flag set")

